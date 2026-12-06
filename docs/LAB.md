# ReconX Security Testing Lab

This demonstration runs entirely on localhost.

## Setup

```bash
mkdir -p reports evidence
umask 077

openssl req -x509 -newkey rsa:2048 -sha256 \
-nodes -days 90 \
-keyout lab/key.pem \
-out lab/cert.pem \
-subj "/CN=127.0.0.1" \
-addext "subjectAltName=IP:127.0.0.1"

chmod 600 lab/key.pem
```

## Baseline Assessment

Start the lab in a separate terminal:
```bash
python lab/server.py
```

From the ReconX terminal:

```bash
reconx audit --port 8443 --tls \
--ca lab/cert.pem \
--json reports/https-before.json
```

## Apply Remediation

Stop the lab server using Ctrl+C.

Restart it with the additional security headers:

```bash
python lab/server.py --hardened
```

## Retest

```bash
reconx audit --port 8443 --tls \
--ca lab/cert.pem \
--json reports/https-after.json
```

## Compare Results

```bash
reconx history save reports/https-before.json
reconx history save reports/https-after.json
reconx history list

reconx compare reports/https-before.json reports/https-after.json \
--json reports/remediation-retest.json
```

Use the actual assessment IDs shown by the history command.
For a fresh database, the IDs should be 1 and 2.

```bash
reconx compare 1 2 --json reports/remediation-retest.json
```

Expected changes:

- HTTP-001: REVIEW to PASS
- HTTP-002: REVIEW to PRESENT
- HTTP-003: REVIEW to PRESENT
- HTTP-004: REVIEW to PASS

## Security Notice

Do not expose this test server to external networks.
Never publish the generated private key.
