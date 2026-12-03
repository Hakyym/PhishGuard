# PhishGuard Security Overview

## Purpose and scope

PhishGuard is a defensive phishing-analysis and security-awareness application. This document describes controls visible in the supplied source snapshot. It is not a certification, penetration-test report, or guarantee that the application is free of vulnerabilities.

## Authentication and sessions

- A configured username and Werkzeug password hash are required unless authentication is explicitly disabled by a test configuration.
- Successful login creates an authenticated session and marks it permanent.
- Login attempts are rate-limited.
- Protected application routes redirect unauthenticated users to the login page.
- The health endpoint and static assets are exempt from the login check.
- Session cookies are configured HTTP-only and SameSite=Lax; production forces Secure cookies.
- The application is configured for one login identity, not multi-user account management, role-based access control, or MFA.

## CSRF and response headers

- Flask-WTF CSRF protection is initialized for the application.
- HTML forms include CSRF tokens.
- Response headers include `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, and a Content Security Policy.
- HTML responses receive `Cache-Control: no-store`.

## Rate limiting

Current configured limits include:

| Endpoint category | Limit |
|---|---:|
| Default application limit | 120 per hour |
| Login | 5 per minute |
| URL scanner | 20 per hour |
| Email analyzer | 20 per hour |
| Website analyzer | 10 per hour |

The production configuration rejects the in-memory storage URI. A persistent shared backend such as Redis is required for production. In-memory limits are suitable only for local development and are not shared across multiple worker processes.

## URL analysis

The URL scanner is offline and does not make a network request to the submitted URL. It validates supported schemes, hostnames, and ports, and applies heuristic checks for suspicious characteristics.

A URL that passes syntax validation is not necessarily safe. The scanner does not query a commercial reputation service or inspect the destination server.

## Email analysis

Email analysis is performed on fields manually entered by the user. It evaluates sender and Reply-To addresses, subject/body language, and a bounded number of embedded URLs.

It does not access a mailbox, send email, parse a complete raw RFC email header set, validate SPF/DKIM/DMARC, or verify the true identity of a sender. The entered sender address is user-supplied data and can be forged.

Do not submit real passwords, one-time codes, confidential messages, or personal data.

## Website analysis and SSRF mitigations

Website analysis makes an outbound request to the supplied public website. The inspected implementation includes:

- Explicit DNS A and AAAA resolution.
- A bounded DNS total deadline.
- Rejection of non-global IP addresses.
- Pinned-IP HTTP connections to reduce DNS rebinding exposure.
- Host header, TLS SNI, and certificate hostname preservation.
- TLS certificate verification.
- Proxy inheritance disabled for the analysis session.
- Automatic redirect following disabled.
- Request timeout and response size limit.
- Response and session closure.

These are meaningful SSRF risk-reduction controls, but they do not eliminate every network-layer or parser risk. Production deployments should also apply outbound firewall/egress restrictions and monitor outbound traffic.

Website analysis does not execute JavaScript, submit forms, or enter credentials. It analyses a limited downloaded HTML response and may miss threats that require browser execution, authentication, or multi-step navigation.

## Data storage and reports

- Analysis records are stored in SQLite.
- SQL statements use parameterized values for user-supplied search terms and record data.
- The database schema uses constraints for analysis types, risk scores, and risk-level consistency.
- Schema migrations use a transaction and reject a database schema version newer than the application supports.
- Email body content is not stored as the analysis target; the stored email record uses the sender as target and saves selected metadata and embedded URL results. The full submitted body is not included in the saved details.
- PDF report content is escaped before being inserted into ReportLab paragraphs.

Protect the database file and exported reports as potentially sensitive security records.

## Limits and residual risks

- The detection logic is heuristic and rule-based, not a trained AI/ML classifier.
- No external threat-intelligence feed or reputation API is integrated in the inspected source.
- No malware detonation, sandboxing, browser automation, or JavaScript execution is performed.
- The single-user authentication model does not provide per-user ownership or tenant separation.
- SQLite may not be appropriate for high-concurrency or high-volume deployments.
- The health endpoint is a basic liveness endpoint, not a comprehensive readiness check.
- A low score is not proof of safety, and a high score is not definitive proof of maliciousness.
- Production deployment requires persistent rate-limit storage, HTTPS, a production WSGI server, operational monitoring, backups, and an independent security review.

## Responsible disclosure and use

Only analyse systems and content that you are authorized to inspect. Report suspected vulnerabilities privately to the project maintainer with a reproducible description, affected version, impact, and suggested mitigation. Do not publish secrets, personal data, or exploit details that would put users at risk.
