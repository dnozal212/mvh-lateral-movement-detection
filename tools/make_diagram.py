#!/usr/bin/env python3
"""
make_diagram.py - one-page logging and monitoring architecture for Meridian Valley Health.
Writes docs/architecture.svg (render to PDF/PNG with: rsvg-convert -f pdf -o architecture.pdf architecture.svg)
"""
import os

W, H = 1650, 1275
FONT = "Inter, Arial, Helvetica, sans-serif"
C = {
    "ink": "#1d2733", "muted": "#5b6675", "line": "#c9d1db", "zone": "#f4f6f9",
    "ws": "#eef4fb", "srv": "#f1f0fb", "clin": "#fdf0ef", "mgmt": "#f3f7f1",
    "syslog": "#2f6fdb", "ipfix": "#1e9e6a", "eve": "#e07b00", "action": "#c0392b", "ctl": "#7a5cc7",
}
out = []


def text(x, y, s, size=13, weight=400, color=None, anchor="start", italic=False):
    color = color or C["ink"]
    st = ' font-style="italic"' if italic else ""
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    out.append('<text x="%s" y="%s" font-size="%s" font-weight="%s" fill="%s" text-anchor="%s"%s>%s</text>'
               % (x, y, size, weight, color, anchor, st, s))


def lines(x, y, rows, size=12, gap=None, **kw):
    gap = gap or size + 4
    for i, r in enumerate(rows):
        text(x, y + i * gap, r, size, **kw)
    return y + len(rows) * gap


def box(x, y, w, h, fill="#ffffff", stroke=None, r=8, dash=None, sw=1.2):
    d = ' stroke-dasharray="%s"' % dash if dash else ""
    out.append('<rect x="%s" y="%s" width="%s" height="%s" rx="%s" fill="%s" stroke="%s" stroke-width="%s"%s/>'
               % (x, y, w, h, r, fill, stroke or C["line"], sw, d))


def sensor(x, y, label):
    """East-west Suricata sensor badge: filled circle with S-number."""
    out.append('<circle cx="%s" cy="%s" r="15" fill="%s" stroke="#fff" stroke-width="2"/>' % (x, y, C["eve"]))
    text(x, y + 5, label, 12, 700, "#fff", "middle")


def badge(x, y, w, label, color):
    box(x, y, w, 22, color, color, 11)
    text(x + w / 2, y + 15.5, label, 11, 600, "#fff", "middle")


def arrow(pts, color, width=2.2, dash=None):
    d = " ".join(("M" if i == 0 else "L") + "%s %s" % p for i, p in enumerate(pts))
    ds = ' stroke-dasharray="%s"' % dash if dash else ""
    mk = {"#2f6fdb": "a-sys", "#1e9e6a": "a-ipf", "#e07b00": "a-eve", "#c0392b": "a-act", "#7a5cc7": "a-ctl"}[color]
    out.append('<path d="%s" fill="none" stroke="%s" stroke-width="%s"%s marker-end="url(#%s)"/>' % (d, color, width, ds, mk))


# ------------------------------------------------------------------ frame
out.append('<svg xmlns="http://www.w3.org/2000/svg" width="11in" height="8.5in" viewBox="0 0 %d %d" font-family="%s">' % (W, H, FONT))
defs = "".join('<marker id="%s" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0 L10 5 L0 10 z" fill="%s"/></marker>' % (i, c)
               for i, c in (("a-sys", C["syslog"]), ("a-ipf", C["ipfix"]), ("a-eve", C["eve"]), ("a-act", C["action"]), ("a-ctl", C["ctl"])))
out.append("<defs>%s</defs>" % defs)
out.append('<rect width="%d" height="%d" fill="#ffffff"/>' % (W, H))

text(30, 46, "Meridian Valley Health - Centralized Logging and East-West Monitoring", 26, 700)
text(30, 72, "Detection package for SMB/RDP lateral movement  |  NIST SP 800-92 log management tiers  |  CIS Controls v8.1 Control 8 and 13  |  fictional network", 13, 400, C["muted"])

# tier headers
for x, w, t, sub in ((30, 600, "1  GENERATION  -  where evidence is created", "Sensors sit where workstation, server and clinical traffic crosses"),
                     (665, 330, "2  COLLECTION  -  transport and storage", "Separate logging VLAN, TLS everywhere, one clock"),
                     (1030, 590, "3  ANALYSIS AND RESPONSE", "SIEM correlates, XDR sees hosts and identity, SOAR acts within limits")):
    text(x, 108, t, 14, 700, C["ink"])
    text(x, 126, sub, 11.5, 400, C["muted"])

# ------------------------------------------------------------------ column 1: network
# workstation zone
box(30, 140, 600, 170, C["ws"], "#b8cde8", 10)
text(46, 162, "Workstation zone  10.20.0.0/16", 14, 700)
for i, (n, a, d) in enumerate((("Billing VLAN", "10.20.14.0/24", "BILL-WS-037 (phished)"),
                               ("Nursing VLAN", "10.20.22.0/24", "shared clinical PCs"),
                               ("IT VLAN", "10.20.2.0/24", "IT-WS-015 help desk"))):
    x = 46 + i * 192
    box(x, 174, 180, 70, "#ffffff", "#b8cde8")
    lines(x + 10, 194, [n], 12.5, weight=700)
    lines(x + 10, 212, [a, d], 11.5, color=C["muted"])
lines(46, 266, ["Host firewall: inbound TCP 445/3389 from other workstations denied (CIS 4.5, ATT&CK M1037)",
                "Windows events 4624, 4672, 5140, 5145, 7045 forwarded by WEF -> syslog over TLS"], 11.5, color=C["muted"])

# core switch
box(30, 330, 600, 92, "#ffffff", "#8a96a6", 10, sw=1.5)
text(46, 354, "Core switch (L3)  -  routes workstation VLANs to server zone", 14, 700)
badge(46, 368, 196, "IPFIX exporter E1, 1:1", C["ipfix"])
badge(252, 368, 200, "SPAN -> SENS-CORE-A/B", C["eve"])
lines(46, 410, ["Sees workstation-to-workstation and workstation-to-server traffic (steps 3-6)"], 11.5, color=C["muted"])
sensor(600, 376, "S1")

# internal firewall
box(30, 440, 600, 92, "#ffffff", "#8a96a6", 10, sw=1.5)
text(46, 464, "Internal firewall  -  server zone <-> clinical zone", 14, 700)
badge(46, 478, 170, "IPFIX exporter E2", C["ipfix"])
badge(226, 478, 190, "TAP -> SENS-INTFW-CLIN", C["eve"])
badge(426, 478, 150, "syslog allow/deny", C["syslog"])
lines(46, 520, ["Sees server-to-clinical traffic (step 8). Rule: 445/3389 into clinical only from JUMP01"], 11.5, color=C["muted"])
sensor(600, 486, "S2")

# server and clinical zones
box(30, 552, 292, 238, C["srv"], "#c6c0ea", 10)
text(46, 576, "Server zone  10.30.0.0/16", 14, 700)
srv_rows = [("DC01, DC02", "Tier 0  -  RDP only from JUMP01"),
            ("FS01, FS02, APP01", "file and app servers"),
            ("JUMP01", "only approved admin RDP source"),
            ("BKP01, DEPLOY01", "approved admin-share users")]
y = 600
for n, d in srv_rows:
    lines(46, y, [n], 12.5, weight=700)
    lines(46, y + 16, [d], 11.5, color=C["muted"])
    y += 40
badge(46, 762, 180, "TAP DC uplink -> SENS-DC", C["eve"])
sensor(296, 586, "S3")

box(338, 552, 292, 238, C["clin"], "#eec2bd", 10)
text(354, 576, "Clinical zone  10.40.0.0/16", 14, 700)
lines(354, 600, ["EHR-APP01, PACS01,", "lab, pharmacy, biomedical devices"], 12.5, weight=700, gap=17)
lines(354, 650, ["Patient care runs here. Containment", "is never automatic (see table below).",
                 "Admin access only through JUMP01;", "vendor remote support via a brokered", "session that is logged and time-boxed."],
      11.5, color=C["muted"], gap=16)

# logging VLAN + NTP
box(30, 808, 600, 160, C["mgmt"], "#c3d6bb", 10, dash="6 4")
text(46, 832, "Out-of-band logging VLAN (NIST SP 800-92 separate logging network)", 13.5, 700)
lines(46, 856, ["Sensors and exporters send on management interfaces, not user VLANs, so an attacker",
                "on a workstation can neither read nor flood the log stream.",
                "NTP: two internal stratum-2 servers; every host, switch, firewall, sensor and",
                "collector points at them (CIS 8.4). Offset > 1 s raises a telemetry-health alert.",
                "Sizing: ~2,500 flows/s and ~1,800 events/s peak; collectors kept below 60% load."],
      11.5, color=C["muted"], gap=17)

# ------------------------------------------------------------------ column 2: collection
cols = [
    (140, 150, "Syslog collector / relay", C["syslog"],
     ["RFC 5424 format, structured data", "RFC 5425 TLS, TCP 6514, mutual certs", "Disk buffer if SIEM is unreachable",
      "Sources: Windows hosts, firewall,", "switches, Suricata EVE (via shipper)"]),
    (310, 130, "IPFIX collector", C["ipfix"],
     ["RFC 7011, TCP 4739 / DTLS 4740", "Templates cached per exporter", "Unsampled on E1 and E2 only",
      "Fields: 5-tuple, octets, packets, times"]),
    (460, 170, "Suricata sensors S1-S3 (alert mode)", C["eve"],
     ["EVE JSON: alert, smb, rdp, flow", "community_id on every record", "Rules SIDs 1000101-1000106", "Rule changes only from Git pipeline",
      "(lint, suricata -T, replay, review,", "pilot sensor, then all sensors)"]),
]
for y, h, title, col, rows in cols:
    box(665, y, 330, h, "#ffffff", col, 10, sw=1.8)
    text(681, y + 24, title, 14, 700, col)
    lines(681, y + 46, rows, 11.5, color=C["ink"], gap=17)

box(665, 650, 330, 140, "#ffffff", C["line"], 10)
text(681, 674, "Log store (inside SIEM)", 14, 700)
lines(681, 696, ["90 days hot and searchable (CIS 8.10)", "1 year archive, write-once storage",
                 "SHA-256 hash per daily batch", "SOC: read-only; admins cannot delete", "Covers HIPAA 164.312(b) audit controls"],
      11.5, gap=17)

box(665, 808, 330, 160, "#ffffff", C["ctl"], 10, sw=1.5)
text(681, 832, "Telemetry health checks", 14, 700, C["ctl"])
lines(681, 854, ["Source heartbeat: alert if any source", "  silent > 15 min (CIS 8.2, 8.9)", "IPFIX sequence gaps and template loss",
                 "Weekly known test: file copy between", "  lab hosts must appear in all three feeds"], 11.5, gap=17)

# ------------------------------------------------------------------ column 3: analysis and response
box(1030, 140, 590, 260, "#ffffff", "#1f3a5f", 10, sw=2)
text(1048, 166, "SIEM  -  memory and correlation", 16, 700, "#1f3a5f")
lines(1048, 190, ["Normalizes all three feeds to common fields; joins on source IP, account, community_id, time.",
                  "Baseline: 30 days of account -> host and host -> host pairs."], 11.5, gap=17)
corr = [("C1", "fan-out: one source, >= 6 distinct hosts on TCP 445 in 10 min (from IPFIX)"),
        ("C2", "first-seen: account logs on to a server it never used before"),
        ("C3", "tier breach: help desk on a server; domain admin not from JUMP01"),
        ("C4", "remote service installed (7045) on a server"),
        ("S", "Suricata SIDs 1000101-1000106")]
y = 236
for k, d in corr:
    badge(1048, y - 15, 38, k, "#1f3a5f")
    text(1096, y, d, 11.5)
    y += 24
box(1048, 358, 554, 30, "#eef2f8", "#1f3a5f", 6)
text(1060, 378, "CASE = 2+ different detection types, same source, within 15 minutes  ->  SOAR", 12, 700, "#1f3a5f")

box(1030, 420, 285, 210, "#ffffff", C["line"], 10, sw=1.5)
text(1048, 446, "XDR  -  endpoint + identity", 15, 700)
lines(1048, 470, ["Sees what the network cannot:", "LSASS access (T1003.001),", "process trees, Kerberos/NTLM",
                  "anomalies, pass the hash.", "Sends host alerts to SIEM;", "carries out isolation and", "host-firewall blocks for SOAR."],
      11.5, gap=17)

box(1335, 420, 285, 210, "#ffffff", C["action"], 10, sw=1.5)
text(1353, 446, "SOAR  -  lateral movement playbook", 15, 700, C["action"])
lines(1353, 470, ["1  Enrich: asset tier, owner, CMDB", "2  Snapshot evidence (EVE, flows,", "    logons, 10 min pcap)",
                  "3  Open ticket, page on-call", "4  Act per the automation table", "5  Every action has a tested undo",
                  "    and a named owner"], 11.5, gap=17)

box(1030, 650, 590, 140, "#ffffff", C["line"], 10)
text(1048, 676, "SOC analyst (24x7, two per night shift)", 15, 700)
lines(1048, 700, ["Approves containment on servers and clinical systems; works the case in the SIEM.",
                  "Target: case raised within minutes, analyst decision within 30 minutes.",
                  "In the synthetic replay, the Day 1 activity forms a case 2.5 minutes after the first",
                  "malicious SMB connection, versus 9 days in the real incident."], 11.5, gap=17)

box(1030, 808, 590, 160, "#fffaf2", C["eve"], 10, dash="6 4")
text(1048, 832, "Sensor placement - why east-west is covered", 14, 700, C["eve"])
lines(1048, 856, ["S1 core switch: workstation -> workstation and workstation -> server (steps 3-6)",
                  "S2 internal firewall: server -> clinical zone (step 8)",
                  "S3 DC uplink: anything -> domain controllers (steps 7, 9)",
                  "Blind spot: two hosts on the same access switch never cross a sensor;",
                  "host firewall logs and XDR cover that hop."], 11.5, gap=17)

# ------------------------------------------------------------------ arrows (data flows)
# network -> collectors
arrow([(630, 225), (650, 225), (650, 200), (662, 200)], C["syslog"])          # workstation logs
arrow([(630, 395), (648, 395), (648, 350), (662, 350)], C["ipfix"])           # E1
arrow([(630, 505), (656, 505), (656, 380), (662, 380)], C["ipfix"])           # E2
arrow([(630, 495), (640, 495), (640, 250), (662, 250)], C["syslog"])          # fw syslog
arrow([(615, 376), (644, 376), (644, 500), (662, 500)], C["eve"])             # S1 -> sensors
arrow([(615, 486), (636, 486), (636, 530), (662, 530)], C["eve"])             # S2
arrow([(322, 776), (334, 776), (334, 546), (652, 546), (652, 560), (662, 560)], C["eve"])   # S3, via gap between zones
arrow([(322, 700), (328, 700), (328, 539), (646, 539), (646, 270), (662, 270)], C["syslog"])   # server logs
# collectors -> SIEM
arrow([(995, 200), (1027, 200)], C["syslog"])
arrow([(995, 375), (1012, 375), (1012, 290), (1027, 290)], C["ipfix"])
arrow([(995, 540), (1018, 540), (1018, 340), (1027, 340)], C["eve"])
# SIEM <-> XDR, SIEM -> SOAR, SOAR -> XDR, SOAR -> analyst
arrow([(1170, 400), (1170, 417)], C["action"])
arrow([(1190, 417), (1190, 403)], C["action"])
arrow([(1480, 400), (1480, 417)], C["action"])
arrow([(1335, 560), (1318, 560)], C["action"])
arrow([(1478, 630), (1478, 647)], C["action"])
# containment back to network (dashed)
arrow([(1030, 600), (1012, 600), (1012, 795), (640, 795), (640, 300), (630, 300)], C["action"], 1.8, "7 5")

# ------------------------------------------------------------------ automation boundary table
ty = 992
text(30, ty + 4, "Automation boundary on a clinical network  -  what SOAR does by itself vs. what waits for an analyst", 15, 700)
hdr = [("Asset class", 30, 300), ("Automatic (no human)", 330, 560), ("Held for analyst approval", 890, 730)]
rows = [
    ("Billing / office workstation", "Isolate host via XDR when a CASE fires (2+ signals); notify user and manager",
     "Release from isolation; re-image decision"),
    ("Nursing / shared clinical PC", "Partial only: block outbound TCP 445/3389 from the host; keep EHR access up",
     "Full isolation, after the charge nurse confirms a spare PC is in use"),
    ("Servers (FS01, APP01) and accounts", "Evidence snapshot, page on-call, force re-auth of help desk account",
     "Isolation, service stop, disabling a domain admin or service account"),
    ("Tier 0 + clinical (DCs, JUMP01, EHR, PACS, biomed)", "Evidence snapshot and page within 5 minutes; nothing else",
     "All containment; Clinical Engineering and the IT director consulted first"),
]
y = ty + 16
box(30, y, 1590, 28, "#1f3a5f", "#1f3a5f", 4)
for t, x, w in hdr:
    text(x + 12, y + 19, t, 12.5, 700, "#fff")
y += 28
for i, r in enumerate(rows):
    box(30, y, 1590, 30, "#ffffff" if i % 2 else "#f4f6f9", C["line"], 0, sw=0.6)
    for (t, x, w), v in zip(hdr, r):
        text(x + 12, y + 20, v, 11.5, 700 if x == 30 else 400)
    y += 30

# legend
ly = y + 24
text(30, ly, "Legend:", 12, 700)
items = [(C["syslog"], "syslog RFC 5424 over TLS (RFC 5425)"), (C["ipfix"], "IPFIX flow records (RFC 7011)"),
         (C["eve"], "Suricata EVE alerts / mirrored traffic"), (C["action"], "case, playbook; dashed = containment to host")]
x = 100
for col, lab in items:
    out.append('<line x1="%s" y1="%s" x2="%s" y2="%s" stroke="%s" stroke-width="3"/>' % (x, ly - 4, x + 30, ly - 4, col))
    text(x + 38, ly, lab, 11.5)
    x += 300
sensor(x + 20, ly - 5, "S")
text(x + 42, ly, "east-west Suricata sensor", 11.5)

text(W - 30, H - 14, "CIS v8.1: 8.2 collect, 8.4 time sync, 8.9 centralize, 8.10 retain 90 days, 13.3 NIDS, 13.4 filter between segments, 13.6 flow logs",
     10.5, 400, C["muted"], "end")

out.append("</svg>")

path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs", "architecture.svg")
open(path, "w").write("\n".join(out))
print("wrote", os.path.normpath(path))
