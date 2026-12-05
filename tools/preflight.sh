#!/usr/bin/env bash
# preflight.sh - check everything the MVH walkthrough needs before you record.
#
#   bash tools/preflight.sh            quick checks (about 5 seconds)
#   bash tools/preflight.sh --full     also runs the Suricata tests and the correlation,
#                                      then puts the committed result files back
#
# Changes nothing in your project (with --full, validation/ is restored afterwards).

set -u
cd "$(dirname "$0")/.." || { echo "Cannot find the project folder"; exit 1; }

FULL=0; [[ "${1:-}" == "--full" ]] && FULL=1
pass=0; warn=0; fail=0
G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; B=$'\e[1m'; N=$'\e[0m'

ok()   { printf "  ${G}PASS${N}  %s\n" "$1"; pass=$((pass+1)); }
wn()   { printf "  ${Y}WARN${N}  %s\n" "$1"; [[ -n "${2:-}" ]] && printf "        fix: %s\n" "$2"; warn=$((warn+1)); }
bad()  { printf "  ${R}FAIL${N}  %s\n" "$1"; [[ -n "${2:-}" ]] && printf "        fix: %s\n" "$2"; fail=$((fail+1)); }
head_(){ printf "\n${B}%s${N}\n" "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }

echo "${B}MVH walkthrough preflight${N}  ($(date '+%a %b %d %H:%M'))  folder: $(pwd)"

# ------------------------------------------------------------------ tools
head_ "1. Tools"
if have suricata; then ok "Suricata: $(suricata -V 2>&1 | grep -o 'version [0-9.]*' | head -1)"
else bad "Suricata not installed" "sudo add-apt-repository -y ppa:oisf/suricata-stable && sudo apt update && sudo apt install -y suricata"; fi

CONF=""
for c in /etc/suricata/suricata.yaml /usr/local/etc/suricata/suricata.yaml; do [[ -r "$c" ]] && CONF="$c" && break; done
if [[ -n "$CONF" ]]; then ok "Suricata settings readable: $CONF"
elif [[ -d /etc/suricata ]]; then
  bad "Suricata settings not readable by your user (tests will say 'suricata.yaml not found')" "sudo chmod -R o+rX /etc/suricata"
else bad "suricata.yaml not found" "sudo apt install --reinstall -y suricata"; fi

have python3 && ok "Python: $(python3 --version 2>&1)" || bad "python3 not installed" "sudo apt install -y python3"
have git     && ok "Git: $(git --version | cut -d' ' -f3)" || bad "git not installed" "sudo apt install -y git"
have jq      && ok "jq (for the on-camera alert view)" || wn "jq not installed (needed for the jq commands in segment 4)" "sudo apt install -y jq"
have explorer.exe && ok "Windows apps reachable (explorer.exe)" || wn "explorer.exe not reachable; can't open the workbook from Ubuntu" "open files from Windows File Explorer instead"
have notepad.exe  && ok "notepad.exe reachable" || wn "notepad.exe not reachable" "open the rules file from Windows instead"

# ------------------------------------------------------------------ files
head_ "2. Project files"
check_file() { [[ -s "$1" ]] && ok "$1" || bad "$1 is missing or empty" "${2:-}"; }
check_file rules/mvh-lateral-movement.rules
check_file config/address-groups.yaml
check_file evidence/pcaps/known_bad.pcap  "python3 tools/make_pcaps.py"
check_file evidence/pcaps/known_good.pcap "python3 tools/make_pcaps.py"
check_file evidence/flows/ipfix_flows.csv "python3 tools/make_telemetry.py"
check_file evidence/logs/windows_security.log "python3 tools/make_telemetry.py"
check_file tests/run_tests.sh
check_file .github/workflows/rules-ci.yml
check_file docs/CHANGE_PROCESS.md
check_file docs/MVH_ATTACK_Coverage_Matrix.xlsx "copy the workbook from Downloads into docs/"
check_file docs/architecture.pdf
check_file validation/validation-output.txt "bash tests/run_tests.sh, then commit validation/"
check_file validation/correlation-output.txt "python3 tools/correlate.py --eve out/known_bad/eve.json > validation/correlation-output.txt"

# ------------------------------------------------------------------ content that the script on camera relies on
head_ "3. Results you'll talk about"
V=validation/validation-output.txt
if [[ -s $V ]]; then
  grep -q "RESULT: PASS" $V && ok "Committed validation run says RESULT: PASS" || bad "validation-output.txt does not say RESULT: PASS" "bash tests/run_tests.sh and fix any FAIL before recording"
  for s in 1000101 1000102 1000103 1000104 1000105 1000106; do
    grep -Eq "^  $s +>= 1 +[1-9][0-9]* +PASS" $V || bad "SID $s did not alert on known_bad in the committed run"
  done
fi
grep -q "sid:1000106; rev:2" rules/mvh-lateral-movement.rules && ok "Rule 1000106 is the fixed version (rev 2)" \
  || bad "Rule 1000106 is still rev 1 (the version that never fires)" "Part 4, step 3 of the step-by-step guide"
C=validation/correlation-output.txt
if [[ -s $C ]]; then
  grep -q "+0:02:30" $C && ok "Correlation: Case 1 opens at +0:02:30" || wn "Correlation output doesn't show Case 1 at +0:02:30" "re-run Part 5"
  grep -q "S1000" $C && ok "Correlation includes Suricata alerts" || wn "Correlation was run without --eve (no Suricata alerts joined)" "python3 tools/correlate.py --eve out/known_bad/eve.json > $C"
  grep -Eq "^ +14:2[0-9]:[0-9]{2} +S1000" $C && ok "Correlation times are in UTC" || wn "Suricata times in correlation look like local time, not UTC" "apply the one-line fix at the top of Part 5"
  grep -q "correlated cases: 0" $C && ok "Baseline check: 0 cases on normal days" || wn "Baseline false-positive line not found"
fi
grep -q "astimezone(dt.timezone.utc)" tools/correlate.py && ok "correlate.py has the UTC fix" || wn "correlate.py is missing the UTC fix" "Part 5, 'First, a one-line fix'"

# ------------------------------------------------------------------ git and github
head_ "4. Git and GitHub"
if git rev-parse --git-dir >/dev/null 2>&1; then
  ok "Git repository found ($(git rev-list --count HEAD) commits)"
  [[ "$(git branch --show-current)" == "main" ]] && ok "On branch main" || wn "On branch $(git branch --show-current), not main" "git switch main"
  name=$(git config user.name); mail=$(git config user.email)
  [[ -n "$name" && -n "$mail" ]] && ok "Git identity: $name <$mail>" || bad "Git name/email not set" "git config --global user.name dnozal212; git config --global user.email davenozal@live.com"
  git log --oneline | grep -qi "1000106" && ok "History shows the 1000106 fix (for the git log on camera)" || wn "No 1000106 commit in history"
  if [[ -z "$(git status --porcelain)" ]]; then ok "Working folder clean (everything committed)"
  else wn "Uncommitted changes: $(git status --porcelain | wc -l) file(s)" "if only validation/ changed from a dry run: git restore validation/"; fi
  if git remote get-url origin >/dev/null 2>&1; then
    ok "GitHub remote: $(git remote get-url origin)"
    ahead=$(git rev-list --count origin/main..main 2>/dev/null || echo "?")
    [[ "$ahead" == "0" ]] && ok "All commits pushed to GitHub" || wn "$ahead commit(s) not pushed to GitHub yet" "git push (login: Part 6, steps 9b-9e)"
  else wn "No GitHub remote set" "Part 6, section D"; fi
else bad "This folder is not a Git repository"; fi

# ------------------------------------------------------------------ live run
if [[ $FULL -eq 1 ]]; then
  head_ "5. Live run (what you'll do on camera)"
  if bash tests/run_tests.sh > /tmp/mvh_preflight_tests.log 2>&1; then
    ok "bash tests/run_tests.sh -> RESULT: PASS"
  else
    bad "bash tests/run_tests.sh did not pass" "see /tmp/mvh_preflight_tests.log"
  fi
  if have jq && [[ -s out/known_good/eve.json ]]; then
    n=$(jq -c 'select(.event_type=="alert")' out/known_good/eve.json | wc -l)
    [[ "$n" == "0" ]] && ok "jq on known_good prints nothing (no false positives)" || bad "jq found $n alert(s) on known_good"
  fi
  if python3 tools/correlate.py --eve out/known_bad/eve.json > /tmp/mvh_preflight_corr.txt 2>&1 && grep -q "+0:02:30" /tmp/mvh_preflight_corr.txt; then
    ok "Correlation re-run reproduces Case 1 at +0:02:30"
  else bad "Correlation re-run did not reproduce Case 1" "see /tmp/mvh_preflight_corr.txt"; fi
  git restore validation/ 2>/dev/null && ok "validation/ restored to the committed version"
fi

# ------------------------------------------------------------------ summary
echo
printf "${B}Summary:${N} ${G}%d pass${N}, ${Y}%d warning(s)${N}, ${R}%d fail${N}\n" $pass $warn $fail
[[ $FULL -eq 0 ]] && echo "Run 'bash tools/preflight.sh --full' to also run the tests the way you will on camera."
echo "Not checked here: the green run on GitHub's Actions tab (check it in your browser), camera and microphone."
[[ $fail -eq 0 ]]
