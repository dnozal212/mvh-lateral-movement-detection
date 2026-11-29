#!/usr/bin/env python3
"""
make_telemetry.py - synthetic flow records and Windows logon events for Meridian Valley Health.

Writes:
  evidence/flows/ipfix_flows.csv        one row per flow, IPFIX (RFC 7011) information element names
  evidence/logs/windows_security.log    Windows Security events as RFC 5424 syslog lines

Covers a 30-day baseline of normal work (Sep 23 - Oct 22, 2026) followed by the nine-day
intrusion (Oct 23 - Oct 31, 2026). Fully fictional; seeded so every run is identical.
"""
import csv
import datetime as dt
import os
import random

random.seed(20261023)
UTC = dt.timezone.utc
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "evidence")

HOSTS = {
    "10.20.14.37": "BILL-WS-037", "10.20.2.15": "IT-WS-015",
    "10.30.0.10": "DC01", "10.30.0.11": "DC02", "10.30.0.21": "FS01", "10.30.0.22": "FS02",
    "10.30.0.23": "APP01", "10.30.0.50": "BKP01", "10.30.0.60": "DEPLOY01", "10.30.10.5": "JUMP01",
    "10.40.1.10": "EHR-APP01", "10.40.1.20": "PACS01",
}
BILLING_WS = ["10.20.14.%d" % i for i in range(30, 60)]   # billing department workstations
NURSING_WS = ["10.20.22.%d" % i for i in range(10, 80)]   # nursing unit workstations
for ip in BILLING_WS:
    HOSTS.setdefault(ip, "BILL-WS-%03d" % int(ip.split(".")[-1]))
for ip in NURSING_WS:
    HOSTS.setdefault(ip, "NURS-WS-%03d" % int(ip.split(".")[-1]))

# Exporters: the core switch and the internal firewall between user, server and clinical zones
EXPORTER = {"core": "10.0.0.2", "intfw": "10.0.0.1"}

flows, events = [], []


def exporter_for(src, dst):
    zone = lambda ip: ip.split(".")[1]
    return EXPORTER["core"] if zone(src) == zone(dst) else EXPORTER["intfw"]


def flow(t, src, dst, dport, dur=2.0, pkts=None, octets=None):
    if octets and not pkts:
        pkts = max(14, octets // 1380)
    pkts = pkts or random.randint(14, 40)
    octets = octets or pkts * random.randint(180, 420)
    flows.append({
        "flowStartMilliseconds": t.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "flowEndMilliseconds": (t + dt.timedelta(seconds=dur)).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "sourceIPv4Address": src, "destinationIPv4Address": dst,
        "sourceTransportPort": random.randint(49152, 65000), "destinationTransportPort": dport,
        "protocolIdentifier": 6, "packetDeltaCount": pkts, "octetDeltaCount": octets,
        "exporterIPv4Address": exporter_for(src, dst), "samplingInterval": 1,
    })


def logon(t, dst, user, src, ltype, event_id=4624, extra=""):
    """Windows Security event on the destination host, forwarded as RFC 5424 over TLS (RFC 5425)."""
    host = HOSTS.get(dst, dst) + ".mvh.local"
    ws = HOSTS.get(src, "-")
    sev = 5 if event_id in (4672, 5145) else 6
    pri = 10 * 8 + sev                    # facility 10 = security/authorization (authpriv)
    stamp = t.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    sd = ('[win@32473 EventID="%d" LogonType="%s" TargetUserName="mvh\\\\%s" IpAddress="%s" '
          'WorkstationName="%s"%s]' % (event_id, ltype, user, src, ws, extra))
    msg = {4624: "An account was successfully logged on.", 4672: "Special privileges assigned to new logon.",
           5145: "A network share object was checked to see whether client can be granted desired access.",
           7045: "A service was installed in the system."}[event_id]
    app = "Service-Control-Manager" if event_id == 7045 else "Microsoft-Windows-Security-Auditing"
    events.append((t, "<%d>1 %s %s %s - %d %s %s"
                   % (pri, stamp, host, app, event_id, sd, msg)))


def at(day, hh, mm, ss=0.0):
    return dt.datetime(2026, 9, 23, tzinfo=UTC) + dt.timedelta(days=day, hours=hh, minutes=mm, seconds=ss)


def smb(t, src, dst, user, share, ltype=3, privileged=False, octets=None):
    flow(t, src, dst, 445, dur=random.uniform(0.5, 6), octets=octets)
    logon(t + dt.timedelta(milliseconds=40), dst, user, src, ltype)
    if privileged:
        logon(t + dt.timedelta(milliseconds=41), dst, user, src, ltype, 4672)
    logon(t + dt.timedelta(milliseconds=90), dst, user, src, ltype, 5145, ' ShareName="\\\\\\\\*\\\\%s"' % share)


def rdp(t, src, dst, user, dur=900):
    flow(t, src, dst, 3389, dur=dur, pkts=random.randint(2000, 9000), octets=random.randint(2_000_000, 9_000_000))
    logon(t + dt.timedelta(seconds=2), dst, user, src, 10)
    logon(t + dt.timedelta(seconds=2, milliseconds=1), dst, user, src, 10, 4672)


# ------------------------------------------------------------------ baseline, days 0-29
clerks = {ip: "bill-%s" % n for ip, n in zip(BILLING_WS, [
    "kdoyle", "mfarah", "jlund", "spark", "tolsen", "aruiz", "bkim", "cnovak", "dlee", "eholm",
    "fberg", "gsato", "hmoss", "iyang", "jwest", "kbell", "lcruz", "mdahl", "nreed", "oshea",
    "pvance", "qrios", "rlowe", "sfinn", "tgray", "ubach", "vcole", "wdunn", "xhale", "ykent"])}
clerks["10.20.14.37"] = "kdoyle"   # the phished clerk

for day in range(30):
    weekday = (dt.date(2026, 9, 23) + dt.timedelta(days=day)).weekday() < 5
    # nightly backup to servers (BKP01, service account, admin shares)
    for srv in ("10.30.0.10", "10.30.0.11", "10.30.0.21", "10.30.0.22", "10.30.0.23"):
        smb(at(day, 6, random.randint(0, 20), random.uniform(0, 59)), "10.30.0.50", srv, "svc-backup", "ADMIN$",
            privileged=True, octets=random.randint(200_000_000, 900_000_000))
    if not weekday:
        continue
    # clerks map the Billing$ department share in the morning
    for ip, user in clerks.items():
        smb(at(day, 13, random.randint(0, 59), random.uniform(0, 59)), ip, "10.30.0.21", user, "Billing$")
    # help desk: a handful of tickets a day, one workstation at a time, from IT-WS-015
    for _ in range(random.randint(2, 5)):
        target = random.choice(BILLING_WS + NURSING_WS)
        smb(at(day, random.randint(14, 21), random.randint(0, 59)), "10.20.2.15", target, "hd-tnguyen", "C$",
            privileged=True)
    # domain admin works on DCs and servers only through the jump host
    rdp(at(day, 15, random.randint(0, 50)), "10.30.10.5", "10.30.0.10", "da-rpatel")
    rdp(at(day, 16, random.randint(0, 50)), "10.30.10.5", random.choice(["10.30.0.21", "10.30.0.23"]), "srv-admin1")
    # nursing workstations talk to the EHR app server over HTTPS (not SMB)
    for ip in random.sample(NURSING_WS, 25):
        flow(at(day, random.randint(12, 23), random.randint(0, 59)), ip, "10.40.1.10", 443, dur=60)

# patch Tuesday: deployment server fans out to every workstation (legitimate fan-out)
for day in (13,):
    t = at(day, 7, 0)
    for i, ws in enumerate(BILLING_WS + NURSING_WS):
        smb(t + dt.timedelta(seconds=i * 2), "10.30.0.60", ws, "svc-deploy", "ADMIN$", privileged=True)

# new hire on day 27 maps Billing$ for the first time (first-seen, but ordinary)
smb(at(27, 14, 5), "10.20.14.58", "10.30.0.21", "bill-znew", "Billing$")

# ------------------------------------------------------------------ intrusion, days 30-38 (Oct 23 - 31)
# Day 30 (Oct 23) matches known_bad.pcap
ws = "10.20.14.37"
t = at(30, 14, 22, 0)
for i, peer in enumerate(range(40, 48)):
    smb(t + dt.timedelta(seconds=9 * i), ws, "10.20.14.%d" % peer, "hd-tnguyen", "ADMIN$", privileged=True)
t = at(30, 14, 23, 52)
smb(t, ws, "10.30.0.21", "hd-tnguyen", "ADMIN$", privileged=True, octets=2_400_000)
logon(at(30, 14, 23, 59), "10.30.0.21", "hd-tnguyen", ws, 3, 7045, ' ServiceName="SvcUpdate" ImagePath="%SystemRoot%\\\\Temp\\\\svcupd.exe"')
rdp(at(30, 14, 24, 28), ws, "10.30.0.21", "hd-tnguyen", dur=7200)
rdp(at(30, 17, 24, 28), "10.30.0.21", "10.30.0.10", "da-rpatel", dur=3600)
smb(at(30, 17, 26, 28), "10.30.0.21", "10.30.0.10", "da-rpatel", "C$", privileged=True)

# Days 31-37: low and slow from FS01, after hours, using the domain admin account
for day in range(31, 38):
    hh = random.choice([3, 4, 5])
    rdp(at(day, hh, random.randint(0, 59)), "10.30.0.21", random.choice(["10.30.0.10", "10.30.0.11"]), "da-rpatel")
    for srv in random.sample(["10.30.0.22", "10.30.0.23", "10.40.1.10", "10.40.1.20"], 2):
        smb(at(day, hh, random.randint(0, 59)), "10.30.0.21", srv, "da-rpatel", "C$", privileged=True)

# Day 35: copy of the AD database pulled from DC01 to FS01 (T1003.003 then T1570/T1039)
smb(at(35, 4, 12), "10.30.0.21", "10.30.0.10", "da-rpatel", "C$", privileged=True, octets=1_850_000_000)

# Day 38 (Oct 31): discovered


def write():
    os.makedirs(os.path.join(ROOT, "flows"), exist_ok=True)
    os.makedirs(os.path.join(ROOT, "logs"), exist_ok=True)
    flows.sort(key=lambda r: r["flowStartMilliseconds"])
    with open(os.path.join(ROOT, "flows", "ipfix_flows.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(flows[0].keys()))
        w.writeheader()
        w.writerows(flows)
    events.sort(key=lambda e: e[0])
    with open(os.path.join(ROOT, "logs", "windows_security.log"), "w") as f:
        for _, line in events:
            f.write(line + "\n")
    print("flows:", len(flows), "events:", len(events))


if __name__ == "__main__":
    write()
