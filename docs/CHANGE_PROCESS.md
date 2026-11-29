# How a rule change reaches production sensors

Rules are code. Nobody edits a rule on a sensor. Every change, including a change to an address group in `config/address-groups.yaml`, follows the same six stages.

| Stage | What happens | Who | Gate to pass |
|---|---|---|---|
| 1. Branch | Write or change the rule on a feature branch. New rule: next free SID in 1000101-1000199. Changed rule: increment `rev` and update `updated_at`. Add or update the known-bad and known-good traffic in `tools/make_pcaps.py` if the change needs new test cases. | Detection engineer | Commit message states the ATT&CK technique and the reason |
| 2. Automated tests | The pull request triggers `.github/workflows/rules-ci.yml`: lint (SID range, rev bump, ATT&CK metadata, alert-only), `suricata -T`, replay `known_bad.pcap` (every SID must alert) and `known_good.pcap` (no SID may alert). | CI pipeline | All checks green. Merge is blocked otherwise. |
| 3. Peer review | A second engineer reviews the logic, the expected false-positive sources (backup, deployment, vendor remote support, clinical device management) and the attached `validation-output.txt`. | Second engineer | One approving review. Author cannot approve own change. |
| 4. Pilot sensor | Merge to `main` deploys to the pilot sensor (SENS-CORE-A) in **alert** mode and reloads with `suricatasc -c reload-rules`. Watch alert volume for 72 hours. Tune with `threshold` or `detection_filter` through a new pull request (back to stage 1). | Pipeline, on-call analyst | Alert volume within the expected range; no unexplained hits |
| 5. All sensors | SOC Manager approves the `production-sensors` environment. Rules go to every east-west sensor, still in **alert** mode. | SOC Manager | Change ticket closed with the Git SHA |
| 6. Drop mode (optional) | Only for rules on inline sensors, only after 30 days with no false positives, and **never** on a sensor in front of clinical systems (EHR, PACS, lab, pharmacy, biomedical devices). | SOC Manager + Clinical Engineering | Written approval from both |

## Rollback

Anyone on call can roll back without approval, because a noisy or broken rule is itself an incident.

1. `git revert <sha>` on `main` (or revert the merge commit). The pipeline redeploys the previous rule set.
2. If the pipeline is down: copy the last known-good rules file from the previous release tag to the sensor and run `suricatasc -c reload-rules`.
3. Open a ticket within one business day explaining what went wrong; the fix goes back through stage 1.

Target: rollback complete within 15 minutes of the decision.

## Why this order

The cheapest checks run first. A missing semicolon is caught by `suricata -T` in seconds, and a rule that floods on backup traffic is caught by the known-good replay before any analyst sees it. Production exposure starts with one sensor in alert mode, so the worst case of a bad rule is a noisy queue on one sensor for a short time. In the university example from this week's lesson, the backup job flooded six production sensors overnight. This order would have caught that in stage 2.
