# Meridian Valley Health - Lateral Movement Detection Package

Detection package for the SOC Manager after last month's intrusion: a phished billing clerk's workstation was used to reach a file server and a domain controller over SMB and RDP for nine days before anyone noticed. All data in this repository is synthetic and fictional.

## What's here

| Path | Contents |
|---|---|
| `rules/mvh-lateral-movement.rules` | Six Suricata rules (SIDs 1000101-1000106) for SMB and RDP lateral movement |
| `config/address-groups.yaml` | Workstation, server, clinical, domain controller, jump host and admin-source address groups |
| `evidence/pcaps/known_bad.pcap` | Synthetic capture of the attack path. Every rule must alert. |
| `evidence/pcaps/known_good.pcap` | Synthetic capture of normal admin work (backup, deployment, jump host RDP, help desk). No rule may alert. |
| `evidence/flows/ipfix_flows.csv` | 39 days of flow records (IPFIX field names) from the core switch and internal firewall |
| `evidence/logs/windows_security.log` | Windows logon events (4624, 4672, 5145, 7045) as RFC 5424 syslog |
| `tools/make_pcaps.py`, `tools/make_telemetry.py` | Regenerate all evidence (Python 3 standard library only) |
| `tools/inspect_pcap.py` | Decode the captures and verify checksums without Wireshark |
| `tools/correlate.py` | SIEM-style correlation: distinct-destination fan-out, first-seen logons, tier breaches |
| `tools/lint_rules.py`, `tools/count_alerts.py` | Pipeline helpers |
| `tests/run_tests.sh`, `tests/expected.json` | Syntax test and replay tests with pass/fail per SID |
| `.github/workflows/rules-ci.yml` | CI/CD pipeline: test on pull request, pilot sensor, then all sensors |
| `docs/CHANGE_PROCESS.md` | How a rule change is tested, reviewed, deployed and rolled back |
| `docs/MVH_ATTACK_Coverage_Matrix.xlsx` | Attack path with clinical risk ranking, coverage matrix, rule tests, gaps |
| `docs/architecture.svg` / `.pdf` | One-page logging and monitoring architecture (`tools/make_diagram.py`) |
| `validation/` | Test output to submit |

## The rules

| SID | ATT&CK | Fires when | Scoped to avoid |
|---|---|---|---|
| 1000101 | T1021.002 | Admin share (`ADMIN$`, `C$`) opened on a server | Backup server, deployment server, jump host; hidden department shares like `Billing$`; `IPC$` |
| 1000102 | T1021.002 | 5th admin-share connection from one workstation to other workstations within 2 minutes | Help desk fixing one or two machines |
| 1000103 | T1570 | Executable or script written over SMB by a workstation | Deployment server pushes (sourced from the server zone) |
| 1000104 | T1021.001 | RDP from a workstation straight to a server | Admin RDP through the jump host |
| 1000105 | T1021.001, T1078.002 | RDP to a domain controller from anything but the jump host | Jump host sessions |
| 1000106 | T1569.002 via SMB | `svcctl` pipe opened (PsExec-style remote service creation) | Deployment server; normal `srvsvc` share browsing |

## Run the validation

You need Suricata 7 or 8 and Python 3.

- Ubuntu or WSL: `sudo add-apt-repository ppa:oisf/suricata-stable && sudo apt install suricata`
- macOS: `brew install suricata`

```bash
python3 tools/make_pcaps.py          # optional: captures are already committed
bash tests/run_tests.sh              # lint, suricata -T, replay bad and good
python3 tools/correlate.py --eve out/known_bad/eve.json
```

`tests/run_tests.sh` writes `validation/validation-output.txt`. To run the commands by hand:

```bash
suricata -T -c /etc/suricata/suricata.yaml -S rules/mvh-lateral-movement.rules   # plus the --set lines in run_tests.sh
suricata -c /etc/suricata/suricata.yaml -S rules/mvh-lateral-movement.rules -k none -r evidence/pcaps/known_bad.pcap -l out/known_bad
```

## Rule changes

Short version: branch, pull request, automated lint + `suricata -T` + replay against both captures, second-engineer review, pilot sensor in alert mode for 72 hours, SOC Manager approval for all sensors, drop mode never in front of clinical systems. Rollback is `git revert` plus `suricatasc -c reload-rules`. Full process in `docs/CHANGE_PROCESS.md`.
