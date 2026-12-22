# Security Policy

## Reporting a Vulnerability

Zerra is an AppSec tool — we take our own security very seriously.

**Do NOT open a public GitHub issue for security vulnerabilities.** Doing so may expose users of Zerra before a fix is available.

Email `isrosreehari@gmail.com` instead.

We will respond to all valid reports within **48 hours** and aim to have a patch or mitigation available within **7 days** for critical issues.

---

## What to Include

A high-quality report helps us triage and fix faster. Please include:

- **Description** — what is the vulnerability and where does it exist?
- **Impact** — what can an attacker achieve? (data exposure, RCE, privilege escalation, etc.)
- **Steps to reproduce** — exact commands, payloads, or curl requests
- **Environment** — operating system, Zerra version, Python, Node.js and Docker versions
- **Proof of concept** — a minimal script or screenshot if applicable

---

## Supported Versions

| Version | Supported |
|---|:---:|
| `main` branch (latest) | Yes |
| Tagged releases | Yes |
| Older versions | No — please upgrade |

---

## Disclosure Policy

We follow [coordinated vulnerability disclosure](https://en.wikipedia.org/wiki/Coordinated_vulnerability_disclosure):

1. Reporter submits a private report.
2. We confirm receipt within **48 hours**.
3. We investigate and develop a fix.
4. We release the fix and credit the reporter in the release notes (unless anonymity is requested).
5. We notify downstream users via the GitHub Releases page.

---

## Scope

The following are **in scope**:

- Webhook signature bypass (HMAC forgery)
- Secret exposure via API or dashboard
- Remote code execution when Zerra scans a repository or tests a fix
- Reading files outside the allowed scan folders
- Getting past the limits of the hosted demo
- SQL injection or data leakage through the API
- Credential leakage (keychain, `.env`, encrypted fallback)
- Dependency vulnerabilities with direct exploitability

The following are **out of scope**:

- Issues in third-party dependencies without direct exploitability in Zerra
- DoS via resource exhaustion without demonstrated impact
- Access to the API by someone who can already use your machine. It has no login by design
- Social engineering attacks
- Physical access attacks

Thank you for helping keep Zerra and its users safe.
