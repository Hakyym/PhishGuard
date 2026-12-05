# PhishGuard

**A heuristic-based phishing URL, email and website analysis platform**

PhishGuard is a Flask web application that helps users inspect suspicious URLs, manually supplied email content, and publicly accessible webpages for indicators commonly associated with phishing. It assigns a risk score, records completed analyses, and can export individual analysis reports as PDF files.

> **Important:** PhishGuard uses rule-based and heuristic checks. It is not a machine-learning model, a commercial threat-intelligence feed, an antivirus product, or a guarantee that a URL, email, or website is safe. A low risk score means only that the current checks did not identify many known indicators.

## Contents

- [Project capabilities](#project-capabilities)
- [Technology stack](#technology-stack)
- [How analysis works](#how-analysis-works)
- [Security controls](#security-controls)
- [Project structure](#project-structure)
- [Installation on Windows](#installation-on-windows)
- [Configuration](#configuration)
- [Run PhishGuard](#run-phishguard)
- [Run the tests](#run-the-tests)
- [Production deployment](#production-deployment)
- [Limitations](#limitations)
- [Responsible use](#responsible-use)

## Project capabilities

## Application Screenshots

The following screenshots demonstrate the main features and user interface of PhishGuard.

### 1. Dashboard

The main application interface.

![PhishGuard Dashboard](docs/screenshots/dashboard.png)

### 2. URL Scanner

Interface for submitting and analyzing suspicious URLs.

![PhishGuard URL Scanner](docs/screenshots/url-scanner.png)

### 3. Email Analyzer

Analyzes manually submitted email content for potential phishing indicators.

![PhishGuard Email Analyzer](docs/screenshots/email-analyzer.png)

### 4. Website Analyzer

Examines publicly accessible websites for suspicious characteristics.

![PhishGuard Website Analyzer](docs/screenshots/website-analyzer.png)

### 5. Analysis History

Displays previously completed analyses and their risk classifications.

![PhishGuard Analysis History](docs/screenshots/analysis-history.png)

### 6. PDF Report

Example of a generated PhishGuard analysis report.

![PhishGuard PDF Report](docs/screenshots/pdf-report.png)

### 1. URL scanner

Performs offline analysis of a submitted URL. It does not visit the submitted URL. Current checks include:

- HTTP rather than HTTPS.
- IP-address hosts.
- `@` characters in the submitted URL.
- Unusually long URLs and hostnames with many subdomains.
- Potentially deceptive keywords such as `login`, `verify`, `account`, and `password`.
- Known URL-shortening domains and their subdomains.
- Punycode hostnames.
- Selected top-level domains that warrant additional scrutiny.
- Non-standard ports and malformed port specifications.

### 2. Email analyzer

Accepts email information entered by the user:

- Sender address.
- Optional Reply-To address.
- Subject.
- Message body.

It checks for sender/Reply-To differences, urgency, requests for credentials or sensitive information, threatening language, and embedded URLs. It analyses no more than 20 embedded URLs from a submitted message. The application does not connect to an email mailbox, retrieve messages, send email, or parse a complete raw email-header block.

### 3. Website analyzer

Retrieves and inspects a publicly accessible webpage. Its checks include:

- URL characteristics.
- HTTPS use.
- HTTP redirects (automatic redirect following is disabled).
- HTML page title.
- Password fields in forms.
- External links.
- Selected phishing-related language in page text.
- Response content size limits.

The analyzer does not submit forms, execute JavaScript, enter credentials, or follow redirects. DNS A and AAAA records are checked, non-global IP addresses are rejected, and the selected public IP is pinned for the HTTP connection while preserving hostname-based TLS verification.

### 4. Analysis history and reports

- Stores URL, email, and website analysis records in SQLite.
- Shows recent activity on the dashboard.
- Provides searchable and filterable analysis history.
- Provides individual analysis detail pages.
- Exports an individual analysis as a PDF report.

### 5. Login and application protections

- Single-user username/password login configured through environment variables.
- Password hash verification using Werkzeug.
- Session-based authentication.
- CSRF protection for form submissions.
- Security response headers.
- Request rate limits.
- Production configuration checks for secret key, secure session cookies, and persistent rate-limit storage.

## Technology stack

- Python 3.13 (the development environment used for the current project).
- Flask.
- Flask-WTF / WTForms for CSRF-protected forms.
- Flask-Limiter for request rate limiting.
- SQLite for local analysis history.
- Requests and urllib3 for controlled webpage retrieval.
- dnspython for DNS resolution.
- Beautiful Soup for HTML parsing.
- ReportLab for PDF report generation.
- python-dotenv for local environment configuration.
- Werkzeug password hashing.

## How analysis works

Each analysis engine applies a collection of deterministic rules and produces findings, a score from 0 to 100, and a risk classification:

| Score | Classification |
|---:|---|
| 0–29 | Low |
| 30–59 | Medium |
| 60–100 | High |

The score is a heuristic indicator, not a calibrated probability of maliciousness. A high score warrants investigation; a low score does not prove that an item is legitimate.

The URL scanner is offline. The website analyzer makes a network request to the target after URL and DNS validation. The email analyzer only evaluates the text and addresses manually entered into the form.

## Security controls

The current code includes the following safeguards:

- URL scheme, hostname, and port validation.
- Website DNS resolution with a bounded DNS deadline.
- Rejection of private, reserved, and other non-global IP addresses.
- Pinned-IP website connections to reduce DNS rebinding risk.
- TLS certificate verification and hostname/SNI preservation.
- Disabled environment proxy inheritance for website retrieval.
- Disabled automatic redirects.
- Website response size limit of 1,000,000 bytes.
- Request timeouts and response/session cleanup.
- A 1 MiB maximum HTTP request body.
- Email body limit of 20,000 characters at the route and a 20-URL analysis cap.
- Parameterized SQLite queries and database constraints.
- Versioned SQLite schema migration with rejection of newer unsupported schema versions.
- CSRF protection, authentication, security headers, and rate limits.

See [SECURITY.md](SECURITY.md) for the security model and limitations.

## Project structure
```text
PhishGuard/
|-- app/
|   |-- __init__.py
|   |-- database.py
|   |-- routes.py
|   |-- engines/
|   |   |-- __init__.py
|   |   |-- url_detector.py
|   |   |-- email_analyzer.py
|   |   |-- website_analyzer.py
|   |   `-- secure_transport.py
|   |-- static/
|   |   `-- css/
|   |       `-- style.css
|   `-- templates/
|       |-- 404.html
|       |-- _logout.html
|       |-- analysis_details.html
|       |-- email_analyzer.html
|       |-- history.html
|       |-- index.html
|       |-- login.html
|       |-- url_scanner.html
|       `-- website_analyzer.html
|-- tests/
|   |-- test_authentication.py
|   |-- test_database_migrations.py
|   |-- test_email_analyzer.py
|   |-- test_production_configuration.py
|   |-- test_routes.py
|   |-- test_secure_transport.py
|   |-- test_url_detector.py
|   `-- test_website_analyzer.py
|-- config.py
|-- requirements.txt
|-- run.py
|-- .env.example
|-- .gitignore
|-- README.md
|-- INSTALLATION.txt
|-- DEPLOYMENT_NOTES.md
|-- SECURITY.md
`-- SECURITY_UPDATE_README.txt

The `.env` file contains local secrets and must not be committed to version control. The database file is local application data and should be backed up according to the deployment plan.

## Installation on Windows

These instructions assume Windows 10/11 and PowerShell.

### 1. Get the project

Clone the repository or place the project folder at a location such as `C:\PhishGuard`.

### 2. Create and activate a virtual environment

```powershell
cd C:\PhishGuard
py -3.13 -m venv venv
.\venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, use the appropriate execution-policy procedure for your managed device, or activate the environment from Command Prompt with `venv\Scripts\activate.bat`.

### 3. Install dependencies

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

The requirements file includes the Redis Python client for deployments that use Redis-backed rate limiting. A Redis server is a separate service and is not started by installing the Python package.

### 4. Create the local environment file

Copy `.env.example` to `.env`, then set the values described in [Configuration](#configuration). Do not share the `.env` file or commit it.

## Configuration

PhishGuard reads configuration from environment variables and the local `.env` file.

| Variable | Purpose |
|---|---|
| `PHISHGUARD_ENV` | `development` or `production`. |
| `SECRET_KEY` | Flask session-signing secret. Required in production. |
| `PHISHGUARD_USERNAME` | Login username. |
| `PHISHGUARD_PASSWORD_HASH` | Werkzeug password hash, not the plaintext password. |
| `RATELIMIT_STORAGE_URI` | Rate-limit storage URI. Use `memory://` only for local development; production requires persistent shared storage such as Redis. |
| `PHISHGUARD_HOST` | Development bind address; defaults to `127.0.0.1`. |
| `PORT` | Development server port; defaults to `5000`. |
| `PHISHGUARD_DEBUG` | Enables Flask debug mode only when explicitly set to `true`; development use only. |

Generate a secret key:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

Generate a password hash:

```powershell
python -c "from werkzeug.security import generate_password_hash; print(generate_password_hash(input('Password: ')))"
```

Place the generated values in `.env`. Never put a plaintext password or real secret key in source code, screenshots, issue reports, or Git commits.

Example `.env.example`:

```dotenv
PHISHGUARD_ENV=development
SECRET_KEY=replace-with-a-generated-secret
PHISHGUARD_USERNAME=admin
PHISHGUARD_PASSWORD_HASH=replace-with-a-generated-werkzeug-hash
RATELIMIT_STORAGE_URI=memory://
PHISHGUARD_HOST=127.0.0.1
PORT=5000
PHISHGUARD_DEBUG=false
```

The example values are placeholders. Replace them before running the application.

## Run PhishGuard

For local development:

```powershell
python run.py
```

Open `http://127.0.0.1:5000` in a browser and sign in with the configured credentials.

The `/health` endpoint is public and returns a basic application status response. Other application pages require authentication unless authentication is explicitly disabled in a test configuration.

Do not expose the Flask development server directly to the public internet.

## Run the tests

From the project root, with the virtual environment activated:

```powershell
python -m unittest discover -s tests -v
```

The latest full test run reported **96 tests passing** in the development environment at the time this documentation was prepared. Re-run the suite after any code or dependency change; test results can change with the environment.

## Production deployment

Production requires additional infrastructure and operational configuration:

1. Set `PHISHGUARD_ENV=production`.
2. Set a strong, unique `SECRET_KEY`.
3. Configure a dedicated login username and Werkzeug password hash.
4. Configure a persistent rate-limit backend, such as Redis, using `RATELIMIT_STORAGE_URI`.
5. Install and operate a Redis server separately; installing the Python Redis client does not provide the Redis server.
6. Run behind a production WSGI server, not Flask's development server.
7. Terminate HTTPS at a properly configured reverse proxy or load balancer.
8. Configure trusted proxy handling carefully if deployed behind a proxy; do not trust arbitrary forwarded headers.
9. Restrict network access to the application, Redis, and database.
10. Back up the SQLite database and test restoration.
11. Monitor logs, errors, resource use, and rate-limit storage health.
12. Keep dependencies and the host operating system patched.

Detailed guidance is in [DEPLOYMENT_NOTES.md](DEPLOYMENT_NOTES.md).

## Limitations

- Detection is heuristic and rule-based; it does not use a trained AI/ML model.
- No external threat-intelligence or reputation API is integrated in the inspected source.
- Email analysis is manual text analysis; it does not ingest a mailbox or parse full raw email headers.
- URL analysis is offline and cannot determine whether a domain is currently hosting malware.
- Website analysis inspects a limited HTML response and does not execute JavaScript or inspect browser-rendered behavior.
- Automatic redirects are disabled; the destination of a redirect is not recursively analysed.
- The application is configured for a single login identity, not multi-user roles or tenant isolation.
- SQLite is suitable for a small local deployment; concurrent/high-volume production use may require a different database architecture.
- The health endpoint is a basic liveness response, not a full dependency/readiness check.
- Rate limiting depends on the configured storage backend. In-memory limits are not shared across worker processes and reset when the process restarts.

## Responsible use

Use PhishGuard only on URLs, email content, and websites that you are authorized to examine. Do not submit real passwords, authentication codes, private customer data, or confidential messages. Website analysis makes a network request to the target; only inspect public targets when you have a legitimate reason and permission to do so.

PhishGuard is an aid to security awareness and triage. Confirm important findings using independent security tools and qualified security review.
