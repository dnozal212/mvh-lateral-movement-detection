#!/usr/bin/env python3
"""
correlate.py - the SIEM correlation layer, in miniature.

Suricata's threshold and detection_filter count rule matches, not distinct destinations,
and a signature cannot know whether an account has ever logged on to a host before.
This script does those two jobs from flow records and logon events, then joins them
(and Suricata alerts, if you pass an eve.json) into cases keyed on source IP and time.

  python3 tools/correlate.py                       # flows + logs only
  python3 tools/correlate.py --eve out/bad/eve.json # also join Suricata alerts

Detections
  C1  fan-out        one source reaches >= 6 distinct hosts on TCP 445 within 10 minutes (flows)
  C2  first-seen     account logs on (4624 type 3/10) to a server-zone host it never touched in
                     the 30-day baseline (logs)
  C3  tier breach    help desk account on a server, or domain admin logon not sourced from JUMP01 (logs)
  C4  service create remote service installed (7045) on a server (logs)
  S*  Suricata       any alert from rules/mvh-lateral-movement.rules (eve.json)

A case is raised when two or more DIFFERENT detection types share a source IP within 15 minutes.
"""
import argparse
import csv
import datetime as dt
import json
import os
import re
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
EVID = os.path.join(HERE, "..", "evidence")
ADMIN_SOURCES = {"10.30.10.5", "10.30.0.50", "10.30.0.60"}      # jump host, backup, deployment
JUMP = "10.30.10.5"
BASELINE_END = dt.datetime(2026, 10, 23, tzinfo=dt.timezone.utc)
WINDOW = dt.timedelta(minutes=10)
CASE_WINDOW = dt.timedelta(minutes=15)
SD = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')


def ts(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def server_zone(ip):
    return ip.startswith("10.30.") or ip.startswith("10.40.")


def load_flows():
    with open(os.path.join(EVID, "flows", "ipfix_flows.csv")) as f:
        return [dict(r, t=ts(r["flowStartMilliseconds"])) for r in csv.DictReader(f)]


def load_events():
    out = []
    with open(os.path.join(EVID, "logs", "windows_security.log")) as f:
        for line in f:
            parts = line.split(" ", 7)
            fields = dict(SD.findall(line))
            fields["t"] = ts(parts[1])
            fields["host"] = parts[2]
            fields["user"] = fields.get("TargetUserName", "").split("\\")[-1]
            out.append(fields)
    return out


def fan_out(flows):
    hits, by_src = [], defaultdict(list)
    for r in flows:
        if r["destinationTransportPort"] == "445" and r["sourceIPv4Address"] not in ADMIN_SOURCES:
            by_src[r["sourceIPv4Address"]].append(r)
    for src, rs in by_src.items():
        rs.sort(key=lambda r: r["t"])
        last_alert = None
        for i, r in enumerate(rs):
            dsts = {x["destinationIPv4Address"] for x in rs[i:] if x["t"] - r["t"] <= WINDOW}
            if len(dsts) >= 6 and (last_alert is None or r["t"] - last_alert > WINDOW):
                last_alert = r["t"]
                end = max(x["t"] for x in rs[i:] if x["t"] - r["t"] <= WINDOW)
                hits.append(("C1 fan-out", end, src, "%d distinct hosts on TCP 445 in %ds"
                             % (len(dsts), (end - r["t"]).total_seconds())))
    return hits


def logon_detections(events):
    hits = []
    seen = set()
    for e in events:
        if e.get("EventID") == "4624" and e["t"] < BASELINE_END:
            seen.add((e["user"], e["host"]))
    for e in events:
        if e["t"] < BASELINE_END:
            continue
        src, user, host, eid = e.get("IpAddress"), e["user"], e["host"], e.get("EventID")
        dst_ip_zone = not host.startswith(("BILL-WS", "NURS-WS", "IT-WS"))
        if eid == "4624" and dst_ip_zone and (user, host) not in seen:
            seen.add((user, host))
            hits.append(("C2 first-seen", e["t"], src, "%s -> %s (type %s), never seen in 30-day baseline"
                         % (user, host, e.get("LogonType"))))
        if eid == "4624" and dst_ip_zone and user.startswith("hd-"):
            hits.append(("C3 tier breach", e["t"], src, "help desk account %s logged on to server %s" % (user, host)))
        if eid == "4624" and user.startswith("da-") and src != JUMP:
            hits.append(("C3 tier breach", e["t"], src, "domain admin %s logon to %s not from JUMP01" % (user, host)))
        if eid == "7045" and dst_ip_zone:
            hits.append(("C4 service create", e["t"], src, "service installed on %s by %s" % (host, user)))
    return hits


def suricata(eve_path):
    hits = []
    with open(eve_path) as f:
        for line in f:
            r = json.loads(line)
            if r.get("event_type") == "alert":
                a = r["alert"]
                hits.append(("S%d" % a["signature_id"], ts(r["timestamp"]).astimezone(dt.timezone.utc),
                             r["src_ip"], a["signature"]))
    return hits


def cases(hits):
    hits.sort(key=lambda h: h[1])
    out, used = [], set()
    for i, h in enumerate(hits):
        if i in used:
            continue
        group = [j for j, g in enumerate(hits) if g[2] == h[2] and timedelta_ok(h[1], g[1])]
        kinds = {hits[j][0].split()[0] for j in group}
        if len(kinds) >= 2:
            used.update(group)
            out.append([hits[j] for j in group])
    return out


def timedelta_ok(a, b):
    return dt.timedelta(0) <= b - a <= CASE_WINDOW


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--eve", help="eve.json from suricata -r, to join network alerts")
    args = ap.parse_args()
    hits = fan_out(load_flows()) + logon_detections(load_events())
    if args.eve:
        hits += suricata(args.eve)

    first_bad = dt.datetime(2026, 10, 23, 14, 22, tzinfo=dt.timezone.utc)
    print("Individual detections after the baseline period: %d" % len(hits))
    for kind in sorted({h[0] for h in hits}):
        print("  %-18s %d" % (kind, sum(1 for h in hits if h[0] == kind)))
    print()
    cs = cases(hits)
    print("Correlated cases (2+ independent detection types, same source, 15 min): %d" % len(cs))
    for n, c in enumerate(cs, 1):
        start = c[0][1]
        print("\nCase %d  source %s  opened %s  (+%s after first malicious SMB)"
              % (n, c[0][2], c[-1][1].strftime("%Y-%m-%d %H:%M:%S UTC"), str(c[-1][1] - first_bad).split(".")[0]))
        for k, t, src, why in c:
            print("   %s  %-18s %s" % (t.strftime("%H:%M:%S"), k, why))

    print("\nStand-alone high-severity detections (page on these even without a second signal):")
    for k, t, src, why in sorted(hits, key=lambda h: h[1]):
        if (k.startswith("C3") and "DC0" in why) or k.startswith("C4"):
            print("   %s  %-18s %s" % (t.strftime("%Y-%m-%d %H:%M:%S"), k, why))

    # false-positive check: legitimate fan-out and first-seen activity in the baseline
    print("\nBaseline false-positive check (rules run over Oct 5 - Oct 22, incl. Oct 6 patch push to 100 workstations):")
    global BASELINE_END
    saved = BASELINE_END
    BASELINE_END = dt.datetime(2026, 10, 5, tzinfo=dt.timezone.utc)    # last 17 days of baseline treated as "live"
    bl = [h for h in fan_out(load_flows()) + logon_detections(load_events()) if h[1] < saved]
    BASELINE_END = saved
    print("  detections: %d   correlated cases: %d" % (len(bl), len(cases(bl))))
    for h in bl:
        print("   %s  %-18s %s" % (h[1].strftime("%m-%d %H:%M"), h[0], h[3]))


if __name__ == "__main__":
    main()
