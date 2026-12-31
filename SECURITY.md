# Security Policy

## Reporting a vulnerability

Please report security issues **privately** — do not open a public issue with exploit details.

- Preferred: GitHub's **"Report a vulnerability"** button under the **Security** tab (Private
  Vulnerability Reporting).
- Otherwise, open a minimal public issue requesting a private channel, with no exploit detail or
  sensitive data attached.

Include the affected version/commit, the issue and its impact, and reproduction steps.
Acknowledgement is best-effort — this is a personal project.

## Handling of data and secrets

ThreatLens AI analyses security logs, which can contain sensitive data (IP addresses, usernames,
internal hostnames). Keep this in mind:

- **API keys** (`OPENAI_API_KEY`, `VT_API_KEY`, `ABUSEIPDB_API_KEY`) live only in a local `.env`,
  which is git-ignored. Never commit real keys; `.env.example` holds placeholders only.
- With the optional integrations enabled, **log content and indicators are sent to third parties**
  (OpenAI, VirusTotal, AbuseIPDB). Only enable them for logs you are authorised to share, and avoid
  uploading production logs containing personal data without authorisation.
- The app works with no keys configured (local behavioural detection only).

## Scope

This is a demonstration/learning tool. It has **not** been deployed to a public server or
independently security-audited. Run it in development or controlled environments.
