#!/usr/bin/env python3
"""
lint_rules.py - house-style checks that run before Suricata's own parser.

Catches what suricata -T does not: duplicate or out-of-range SIDs, missing rev, missing ATT&CK
metadata, rules that changed without a rev bump (when a base file is given), and an action other
than alert (drop is promoted only through docs/CHANGE_PROCESS.md stage 6).

  python3 tools/lint_rules.py rules/mvh-lateral-movement.rules
  python3 tools/lint_rules.py rules/mvh-lateral-movement.rules --base /tmp/main.rules
"""
import argparse
import re
import sys

OPT = re.compile(r'(\w[\w.]*)\s*(?::\s*((?:[^;\\]|\\.)*))?;')


def parse(path):
    rules = {}
    for n, line in enumerate(open(path), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r'^(\w+)\s+(\w+)\s+(.+?)\s+\((.*)\)\s*$', line)
        if not m:
            yield n, None, "cannot parse rule structure"
            continue
        action, proto, header, body = m.groups()
        opts = {}
        for k, v in OPT.findall(body):
            opts.setdefault(k, []).append(v)
        yield n, dict(action=action, proto=proto, header=header, opts=opts, text=line), None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("rules")
    ap.add_argument("--base", help="rules file from main branch, to enforce rev bumps")
    a = ap.parse_args()
    errors, sids = [], {}
    for n, r, err in parse(a.rules):
        if err:
            errors.append("line %d: %s" % (n, err))
            continue
        o = r["opts"]
        sid = (o.get("sid") or [""])[0].strip()
        where = "line %d sid %s" % (n, sid or "?")
        if not sid.isdigit():
            errors.append("%s: missing sid" % where)
            continue
        if not 1000100 <= int(sid) <= 1000199:
            errors.append("%s: sid outside MVH range 1000100-1000199" % where)
        if sid in sids:
            errors.append("%s: duplicate sid (also line %d)" % (where, sids[sid][0]))
        sids[sid] = (n, r)
        for need in ("msg", "rev", "classtype", "metadata", "flow"):
            if need not in o:
                errors.append("%s: missing %s" % (where, need))
        if "metadata" in o and "mitre_technique_id" not in o["metadata"][0]:
            errors.append("%s: metadata lacks mitre_technique_id" % where)
        if r["action"] != "alert":
            errors.append("%s: action '%s' - new rules ship as alert; drop needs stage-6 approval" % (where, r["action"]))
    if a.base:
        base = {(r["opts"].get("sid") or [""])[0]: r for _, r, e in parse(a.base) if r}
        for sid, (n, r) in sids.items():
            b = base.get(sid)
            if b and b["text"] != r["text"] and b["opts"].get("rev") == r["opts"].get("rev"):
                errors.append("line %d sid %s: rule changed but rev not incremented" % (n, sid))
    for e in errors:
        print("LINT FAIL", e)
    print("lint: %d rules checked, %d problems" % (len(sids), len(errors)))
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
