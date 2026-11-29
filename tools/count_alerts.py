#!/usr/bin/env python3
"""
count_alerts.py - read a Suricata eve.json, list the alerts, and check them against tests/expected.json.

  python3 tools/count_alerts.py out/bad/eve.json  --case known_bad
  python3 tools/count_alerts.py out/good/eve.json --case known_good

Exits 1 if any SID is below its minimum on known_bad, or alerts at all on known_good.
"""
import argparse
import json
import os
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("eve")
    ap.add_argument("--case", required=True, choices=["known_bad", "known_good"])
    ap.add_argument("--expect", default=os.path.join(HERE, "..", "tests", "expected.json"))
    a = ap.parse_args()

    expect = json.load(open(a.expect))[a.case]
    counts, rows = Counter(), []
    with open(a.eve) as f:
        for line in f:
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("event_type") != "alert":
                continue
            al = r["alert"]
            counts[str(al["signature_id"])] += 1
            rows.append("  %s  sid %s  %s:%s -> %s:%s  [%s]  %s" % (
                r["timestamp"][:19], al["signature_id"], r["src_ip"], r.get("src_port", "-"),
                r["dest_ip"], r.get("dest_port", "-"), r.get("app_proto", "-"), al["signature"]))

    print("Alerts in %s (%s):" % (a.eve, a.case))
    print("\n".join(rows) if rows else "  (none)")
    print("\n  SID       expected   actual   result")
    failed = False
    for sid in sorted(set(expect) | set(counts)):
        want, got = expect.get(sid, 0), counts.get(sid, 0)
        ok = (got >= want and (want > 0 or got == 0)) if a.case == "known_bad" else got == 0
        failed |= not ok
        print("  %-9s %-10s %-8d %s" % (sid, (">= %d" % want) if a.case == "known_bad" else "0", got,
                                         "PASS" if ok else "FAIL"))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
