# Getting help

Nethric AI is a pre-release (release-candidate) project with **community support only**.
There is no service-level agreement.

| Need | Where |
|---|---|
| Installation or usage question | GitHub Issues (label `question`) |
| Bug (non-security) | GitHub Issues: include `nethric-ai version` and the relevant `nethric-ai doctor` output |
| Security vulnerability | **Private** report: see [SECURITY.md](SECURITY.md). Never a public issue |
| Feature request | GitHub Issues (label `enhancement`) |

## Diagnostics: you stay in control

`nethric-ai support-bundle` writes a zip file **on your machine**. Nothing is uploaded or
sent.

- **Contents:**
  - doctor results;
  - versions;
  - your configuration (it contains no secrets);
  - container status;
  - with `--include-logs`, the last 500 log lines per service.
- **Redaction:** secrets are redacted automatically.
- **Before sharing:** review every file in the archive and remove anything you consider
  sensitive (hostnames, e-mail addresses, client names). Share only what is needed, and
  only through the channel you choose.

Never post client data, assessment findings or credentials in a public issue.

## Self-help first

1. `nethric-ai doctor`: prerequisites, ports, configuration.
2. `nethric-ai status` and `nethric-ai logs backend --tail 200`.
3. The installation guide (`docs/install.md`) and troubleshooting section.
4. `docs/incident-response.md` if you suspect a security incident.
