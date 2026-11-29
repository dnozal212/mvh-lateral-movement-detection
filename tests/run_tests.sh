#!/usr/bin/env bash
# run_tests.sh - the same checks the CI pipeline runs on every pull request.
#
#   1. house-style lint (SID range, rev, ATT&CK metadata, alert-only)
#   2. suricata -T     syntax and config test
#   3. suricata -r     replay known_bad.pcap  -> every SID must alert
#   4. suricata -r     replay known_good.pcap -> no SID may alert
#
# Writes everything to validation/validation-output.txt (submit that file with the rules).
# Needs Suricata 7 or 8 and python3. Override the config path with SURICATA_CONF=/path/suricata.yaml
set -uo pipefail
cd "$(dirname "$0")/.."

RULES=rules/mvh-lateral-movement.rules
OUT=out
REPORT=validation/validation-output.txt
mkdir -p "$OUT" validation

if [[ -z "${SURICATA_CONF:-}" ]]; then
  for c in /etc/suricata/suricata.yaml /usr/local/etc/suricata/suricata.yaml \
           /opt/homebrew/etc/suricata/suricata.yaml; do
    [[ -f "$c" ]] && SURICATA_CONF="$c" && break
  done
fi
: "${SURICATA_CONF:?suricata.yaml not found; set SURICATA_CONF}"

# Address groups - keep in sync with config/address-groups.yaml
VARS=(
  --set "vars.address-groups.HOME_NET=[10.0.0.0/8]"
  --set "vars.address-groups.EXTERNAL_NET=!\$HOME_NET"
  --set "vars.address-groups.WORKSTATION_NET=[10.20.0.0/16]"
  --set "vars.address-groups.SERVER_NET=[10.30.0.0/16]"
  --set "vars.address-groups.CLINICAL_NET=[10.40.0.0/16]"
  --set "vars.address-groups.DC_SERVERS=[10.30.0.10,10.30.0.11]"
  --set "vars.address-groups.JUMP_HOST=[10.30.10.5]"
  --set "vars.address-groups.ADMIN_SOURCES=[10.30.10.5,10.30.0.50,10.30.0.60]"
)

fail=0
{
  echo "Meridian Valley Health - lateral movement rule validation"
  echo "Run at:   $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
  echo "Commit:   $(git rev-parse --short HEAD 2>/dev/null || echo n/a)"
  echo "Suricata: $(suricata -V 2>&1 | head -1)"
  echo "Config:   $SURICATA_CONF"
  echo

  echo "== 1. Lint =="
  python3 tools/lint_rules.py "$RULES" || fail=1
  echo

  echo "== 2. Syntax test: suricata -T =="
  mkdir -p "$OUT/syntax"
  suricata -T -c "$SURICATA_CONF" "${VARS[@]}" -S "$RULES" -l "$OUT/syntax" > "$OUT/syntax/test.log" 2>&1
  rc=$?
  tail -n 15 "$OUT/syntax/test.log"
  if [[ $rc -ne 0 ]]; then echo "SYNTAX FAIL (exit $rc)"; fail=1; else echo "Syntax OK: all rules loaded (exit 0)"; fi
  echo

  for case in known_bad known_good; do
    echo "== 3/4. Replay: suricata -r evidence/pcaps/$case.pcap =="
    rm -rf "$OUT/$case"; mkdir -p "$OUT/$case"
    suricata -c "$SURICATA_CONF" "${VARS[@]}" -S "$RULES" -k none \
             -r "evidence/pcaps/$case.pcap" -l "$OUT/$case" >/dev/null 2>&1 || { echo "replay error"; fail=1; }
    python3 tools/count_alerts.py "$OUT/$case/eve.json" --case "$case" || fail=1
    echo
  done

  echo "== Protocols Suricata identified (sanity check that SMB and RDP parsed) =="
  for case in known_bad known_good; do
    printf "  %-11s " "$case"
    python3 -c "import json,collections,sys; c=collections.Counter(json.loads(l).get('app_proto','?') for l in open(sys.argv[1]) if '\"event_type\":\"flow\"' in l); print(dict(c))" "$OUT/$case/eve.json"
  done
  echo
  [[ $fail -eq 0 ]] && echo "RESULT: PASS" || echo "RESULT: FAIL"
} 2>&1 | tee "$REPORT"

grep -q "RESULT: PASS" "$REPORT"
