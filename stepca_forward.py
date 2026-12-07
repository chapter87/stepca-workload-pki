#!/usr/bin/env python3
"""Forward step-ca (Smallstep) certificate-issuance events to a SIEM as syslog/UDP in a
simple key=value format (src=.. event=.. path=.. remote=.. from=..) for a custom decoder.

step-ca logs every API request to stdout as a logfmt line. On a successful signing
(path ends /sign or /ssh/sign, status=201) we read the subject, the client address, and
the certificate's validity window, compute its lifetime, and classify:

  * cert-issued    normal short-lived workload cert
  * cert-longlived lifetime over LONGLIVED_MIN minutes  -> a policy anomaly in a PKI whose
                   whole point is short-lived credentials; this is the interesting alert
  * sign-denied    a signing request that did not return 201

Only the event class, the endpoint, the subject (the workload identity) and the client IP
leave the box. No private keys, no tokens, no certificate bytes are forwarded.

Env:
  WAZUH_HOST   (default 127.0.0.1)   SIEM syslog destination
  WAZUH_PORT   (default 514)
  SYSLOG_HOST  (default iam-lab)     hostname placed in the syslog line
  CTR          (default iamlab-stepca)
  LONGLIVED_MIN(default 1440)        lifetime threshold (minutes) for the policy-anomaly alert
"""
import os, re, socket, subprocess, time
from datetime import datetime

# Load a sibling .env (gitignored) for any vars not already set, so the forwarder can be
# pointed at the real SIEM locally while the committed copy keeps safe localhost defaults.
_envf = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
if os.path.exists(_envf):
    for _l in open(_envf):
        _l = _l.strip()
        if _l and not _l.startswith("#") and "=" in _l:
            _k, _v = _l.split("=", 1)
            os.environ.setdefault(_k.strip(), _v.strip().strip('"').strip("'"))

WAZUH = (os.environ.get("WAZUH_HOST", "127.0.0.1"), int(os.environ.get("WAZUH_PORT", "514")))
SYSLOG_HOST = os.environ.get("SYSLOG_HOST", "iam-lab")
CTR = os.environ.get("CTR", "iamlab-stepca")
LONGLIVED_MIN = int(os.environ.get("LONGLIVED_MIN", "1440"))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

# logfmt: key=value where value is bare or "quoted (with \" escapes)"
_KV = re.compile(r'([A-Za-z0-9_.-]+)=("(?:[^"\\]|\\.)*"|\S+)')


def parse_logfmt(line):
    out = {}
    for k, v in _KV.findall(line):
        if v and v[0] == '"':
            v = v[1:-1].replace('\\"', '"')
        out[k] = v
    return out


def sani(v, default="-"):
    v = re.sub(r"\s+", "_", str(v)).strip("_")
    return v or default


def send(ev, path, remote, src_ip):
    ts = time.strftime("%b %e %H:%M:%S")
    msg = (f"<14>{ts} {SYSLOG_HOST} nhilab: src=stepca event={sani(ev)} "
           f"path={sani(path)} remote={sani(remote)} from={sani(src_ip)}")
    s.sendto(msg.encode(), WAZUH)
    print(msg, flush=True)


def lifetime_minutes(d):
    try:
        a = datetime.fromisoformat(d["valid-from"].replace("Z", "+00:00"))
        b = datetime.fromisoformat(d["valid-to"].replace("Z", "+00:00"))
        return (b - a).total_seconds() / 60.0
    except Exception:
        return None


def classify(d):
    """Return (event, path, subject, client_ip, keep)."""
    path = d.get("path", "")
    if not (path.endswith("/sign") or path.endswith("/ssh/sign")):
        return None, path, "", "", False
    subject = d.get("subject") or d.get("sans") or "-"
    client = d.get("remote-address", "-")
    status = d.get("status", "")
    if status != "201":
        return "sign-denied", path, subject, client, True
    mins = lifetime_minutes(d)
    if mins is not None and mins > LONGLIVED_MIN:
        return "cert-longlived", path, subject, client, True
    return "cert-issued", path, subject, client, True


def tailloop():
    while True:
        try:
            p = subprocess.Popen(
                ["podman", "logs", "-f", "--tail", "0", CTR],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            for line in p.stdout:
                line = line.strip()
                if "path=" not in line:
                    continue
                d = parse_logfmt(line)
                ev, path, subject, client, keep = classify(d)
                if not keep:
                    continue
                send(ev, path, subject, client)
        except Exception as e:
            print("reconnect:", e, flush=True)
        time.sleep(3)


if __name__ == "__main__":
    tailloop()
