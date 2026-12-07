# Acceptance gates — step-ca workload PKI

Every gate was verified with a command whose output had to contain a decisive success
token (exit 0 **and** an `EXPECT` match), not a hand-written checkbox. **6/6 met.**

| # | Outcome | Check | Expect |
|---|---------|-------|--------|
| G1 | step-ca container running | `podman inspect -f '{{.State.Running}}' iamlab-stepca` | `true` |
| G2 | CA health endpoint ok | `./chk.sh health` | `HEALTH_OK` |
| G3 | short-lived cert issued + chain verifies to root | `./chk.sh issue` | `ISSUE_OK` |
| G4 | wired into the lab fire-up | `grep iamlab-stepca fireup.sh` | `STEPCA_IN_FIREUP` |
| G5 | an issuance reaches the SIEM (rule 100740) | `./chk.sh wazuh` | `WAZUH_OK` |
| G6 | a refused signing request raises the anomaly rule (100742) | `./chk.sh wazuh-denied` | `WAZUH_OK` |

G3 is the core PKI proof: a leaf certificate is issued with a 30-minute lifetime and its
chain verifies back to the CA root. G6 is the interesting detection: the CA's provisioner
caps certificate lifetime (24h by default), so a request for a longer-lived certificate is
**refused** — and that refusal is shipped to the SIEM as a policy anomaly. The refusal is
its own positive control: the check can only pass if the CA actually enforced the policy
and the forwarder actually classified the denial.

Built and verified under an acceptance-gate discipline: gates written before the work, each
check an inspected command oracle with a negative control, re-verified before being called
done — not a trusted self-report.
