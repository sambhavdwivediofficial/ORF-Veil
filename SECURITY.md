# Security Policy

Veil is privacy and security software. If you find a vulnerability, how
you report it matters — please read this before opening a public issue.

## Reporting a vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**
A public issue tells every potential attacker about the problem before a
fix exists.

Instead, report privately:

- Email: sambhavdwivedi@outlook.com *(placeholder — replace with a real,
  monitored address before this policy is relied upon)*
- Or use GitHub's private vulnerability reporting
  (`Security` tab → `Report a vulnerability`) on this repository.

Please include:

- A description of the vulnerability and its impact
- Steps to reproduce it, or a proof-of-concept if you have one
- The affected version or commit hash
- Your assessment of severity, if you have one — helpful, not required

## What happens next

- We aim to acknowledge a report within **5 business days**.
- We aim to provide an initial assessment (confirmed, not a bug, need
  more information) within **10 business days**.
- We will credit you in the fix's changelog entry and release notes,
  unless you ask to remain anonymous.
- We ask that you give us a reasonable window to ship a fix before any
  public disclosure — typically **90 days**, sooner if the fix ships
  earlier, longer only by mutual agreement for unusually complex issues.

## Scope

In scope:

- `veil-core`, `veil-relay`, `veil-routing`, `veil-sdk`, `veil-cli` —
  the cryptography, wire protocol, and networking code in this
  repository
- The Docker deployment configuration in `docker/`

Out of scope (report responsibly elsewhere, or note that these are
already documented, not hidden):

- Anything already listed as a known, documented gap in
  [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — those aren't
  surprises, they're the current honest state of the project
- Denial-of-service reports that require overwhelming resources
  disproportionate to any realistic attacker (e.g. "if you have more
  bandwidth than the relay, you can degrade it")
- Vulnerabilities in third-party dependencies — please report those
  upstream; we'll track and update once a fix is released

## A note on maturity

Veil has **not** been independently security-audited. Treat it, and any
vulnerability report about it, in that light — this is pre-audit,
early-stage software, not a hardened production system with a mature
security track record.
