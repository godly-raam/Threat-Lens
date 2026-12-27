# Security policy

## Project status

Threat Lens is a research prototype for static file triage. It is not a production antivirus, endpoint detection and response (EDR) platform, malware sandbox, or endpoint-isolation system.

Do not upload confidential, regulated, or sensitive files to the public demo unless the service's access controls, provider terms, logs, and retention configuration have been reviewed for that use.

## Reporting a vulnerability

Please do not publish exploit details, malicious attachments, credentials, or sensitive proof-of-concept material in a public issue.

Use GitHub's private vulnerability reporting flow if it is enabled for this repository (Security → Advisories → Report a vulnerability). If it is unavailable, contact the repository maintainer privately through their GitHub profile and request a secure reporting channel.

Include a concise description, affected component/version, reproduction steps using harmless test data where possible, impact, and sanitized logs. Do not attach real malware or private user files to a public report.

## Known boundaries

- PE classification is closed-set and the top softmax score is not calibrated malware probability.
- Image entropy and LSB checks are heuristics and can produce false positives.
- PDF inspection scans visible bytes and decompressed Flate streams; it is not full object parsing.
- Browser interception coverage depends on site behavior and supported attachment paths.
- Optional API-key and in-memory rate-limit controls exist, but the public API still requires production work around distributed abuse controls, monitoring, and verified data retention.

These are known product limitations, not security guarantees.
