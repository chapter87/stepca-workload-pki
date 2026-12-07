# stepca-workload-pki

A [Smallstep `step-ca`](https://smallstep.com/docs/step-ca/) certificate authority in a home
identity lab, issuing **short-lived** X.509 certificates for workload identities — and
shipping every issuance, and every *refusal*, to Wazuh. The interesting detection isn't
"a cert was issued"; it's "someone asked for a certificate the policy forbids."

This is the PKI substrate the rest of the lab's machine-to-machine trust is meant to stand
on: an mTLS broker or a SPIRE deployment needs something to issue the certificates, and it
should issue ones that expire in minutes, not years. It's a working single-node build on
rootless Podman, brought up by one idempotent script, checked by six acceptance gates.

## Why short-lived certificates

Most of the credential problems I keep running into come down to lifetime. A secret that
lives for a year is a secret you have to rotate, store, and watch for a year. A certificate
that lives for thirty minutes is barely worth stealing — by the time an attacker uses it,
it's expired, and there was never a long-lived thing sitting on disk to steal in the first
place. A workload CA makes short lifetimes the default instead of the thing you keep meaning
to configure. That's the whole pitch: issuance is cheap and automatic, so nothing needs to
hold a standing credential.

Which makes the opposite — a *long*-lived certificate coming out of this CA — a smell worth
alerting on. That's what the detection half is about.

## Shape

```
 workload ──POST /sign (short-lived req)──▶ step-ca ──┐
                                             (:9000 HTTPS, provisioner-gated)
                                                │      ├─ 201 issued   -> log line
                                                │      └─ 403 refused  -> log line (policy)
                                                ▼
                                        request log (stdout)
                                                │
                                   stepca_forward.py (podman logs -f)
                                                │  classifies: cert-issued | cert-longlived | sign-denied
                                                │  syslog/UDP  src=stepca event=.. path=.. remote=..
                                                ▼
                                       Wazuh manager ── 100740 / 100741 / 100742 ── alert
```

## What it proves

- A workload cert is issued with a 30-minute lifetime and its chain **verifies** to the CA root.
- A request that violates policy (a lifetime past the provisioner's maximum) is **refused**
  by the CA with a 403 — short lifetimes are enforced, not merely suggested.
- Both the issuance and the refusal reach the SIEM and raise rules, so the PKI's behaviour is
  visible to the blue team.

## Run it

Prereqs: `podman` (rootless is fine), `curl`.

```bash
cp .env.example .env && chmod 600 .env     # set STEPCA_PASS and your SIEM target
./up.sh                                     # idempotent: first run auto-initializes the PKI
```

`up.sh` prints `STEPCA_UP_DONE` once the CA answers `{"status":"ok"}` on `/health`. The CA
speaks HTTPS only (it's a CA), so health checks use `curl -k` against its own cert.

Check the outcomes:

```bash
./chk.sh health        # -> HEALTH_OK
./chk.sh issue         # -> ISSUE_OK   (30m cert issued, chain verified)
./chk.sh wazuh         # -> WAZUH_OK   (needs WAZUH_GREP set; see .env.example)
./chk.sh wazuh-denied  # -> WAZUH_OK   (a refused request raised the anomaly rule)
```

## Detection

`stepca_forward.py` runs as a small user service and tails the CA's request log from inside
the container (`podman logs -f`). For each signing request it reads the endpoint, the client
IP, and the certificate's validity window, computes the lifetime, and classifies:

| event | meaning |
|-------|---------|
| `cert-issued` | a normal short-lived workload cert (rule **100740**, level 3) |
| `cert-longlived` | lifetime over `LONGLIVED_MIN` minutes — a policy anomaly (rule **100741**, level 8) |
| `sign-denied` | the CA refused the request, e.g. lifetime past the provisioner max (rule **100742**, level 6) |

Only the event class, the endpoint, the subject, and the client IP are forwarded — never a
private key, a token, or certificate bytes. `wazuh/stepca_rules.xml` carries the rules; the
`zz_` filename prefix it ships under is load-bearing (Wazuh loads `etc/rules/*.xml`
alphabetically and the decoder base rule must load first).

The `sign-denied` path is the one I like, because it has a built-in positive control: the
only way to make it fire is to get the CA to actually enforce its lifetime cap. A request
for a 72-hour certificate against a provisioner that maxes out at 24 hours comes back 403,
and that refusal is what raises the alert.

## Gotchas

- **Auto-init is env-driven.** The image initializes the PKI on first run from
  `DOCKER_STEPCA_INIT_*` variables (name, DNS names, provisioner, password). On an existing
  volume it skips init and just serves, which is what makes `up.sh` safe to re-run.
- **Health is HTTPS-only.** There's no plaintext port; a health check without `-k` fails
  against the CA's self-signed cert, which looks like a connectivity problem but isn't.
- **The provisioner cap is the point.** A JWK provisioner defaults to a 24-hour maximum
  certificate duration. Don't raise it to make a demo easier — the cap refusing an
  over-long request is exactly the behaviour worth keeping and alerting on.

## Where it goes next

- Issue certs over **ACME** so workloads enrol themselves, and add an **SSH CA** so host and
  user SSH certificates come from the same root.
- Wire it under the lab's mTLS broker and a SPIRE deployment as the shared trust anchor, so
  workload identity and short-lived certs are the same system.
- Move the CA key password out of an env var into a secrets engine that releases it at start.

## Layout

```
up.sh                 idempotent bring-up on rootless Podman (auto-init PKI)
chk.sh                gate helper: health | issue | wazuh | wazuh-denied
stepca_forward.py     request log -> SIEM syslog forwarder (classifies issuance vs refusal)
wazuh/
  stepca_rules.xml    Wazuh detection rules (100740 / 100741 / 100742)
GATES.md              the six acceptance gates
.env.example          secrets/target template (copy to .env, never commit .env)
```

## License

MIT — see [LICENSE](./LICENSE).
