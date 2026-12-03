# PhishGuard Deployment Notes

This document describes deployment prerequisites and operational safeguards for the current PhishGuard implementation. It is not a claim that a production environment has already been deployed or penetration-tested.

## 1. Deployment status

The application has production configuration checks, authentication, CSRF protection, security headers, rate limiting, and a SQLite database. A production deployment still requires infrastructure and operational validation.

**Do not run `python run.py` in production.** The entry point intentionally raises an error when `PHISHGUARD_ENV=production` to prevent use of Flask's development server.

## 2. Required environment configuration

Set these variables in the deployment environment or a protected environment file:

```dotenv
PHISHGUARD_ENV=production
SECRET_KEY=<unique-random-secret>
PHISHGUARD_USERNAME=<deployment-login>
PHISHGUARD_PASSWORD_HASH=<werkzeug-password-hash>
RATELIMIT_STORAGE_URI=redis://<redis-host>:6379/0
```

Additional variables such as `PORT` are determined by the chosen WSGI server and hosting platform.

### Secret generation

Generate a secret key in a trusted environment:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

Generate a Werkzeug password hash:

```powershell
python -c "from werkzeug.security import generate_password_hash; print(generate_password_hash(input('Password: ')))"
```

Do not place plaintext credentials in source code or commit them to Git.

## 3. Redis rate-limit storage

The production application rejects `memory://` storage. Configure a persistent shared backend, for example:

```dotenv
RATELIMIT_STORAGE_URI=redis://localhost:6379/0
```

Requirements:

- Install and operate a Redis server separately.
- The Python dependency `redis` is included in `requirements.txt` to provide the client library used by Flask-Limiter's Redis storage.
- Restrict Redis to trusted application hosts; do not expose it publicly.
- Use authentication and TLS where required by the hosting environment.
- Use a dedicated database/instance and credentials for the application.
- Monitor Redis availability, memory, persistence, and connection errors.
- Confirm the Redis URI syntax and TLS options against the actual Redis hosting provider.

A Redis Python package alone is not a Redis server. The application cannot use Redis until the server is running and reachable.

## 4. WSGI server

Use a production WSGI server appropriate for the operating system and hosting platform. Examples include Waitress on Windows or Gunicorn on supported Unix-like systems.

The `run.py` module exposes the Flask application object as `app`, so a WSGI server can target `run:app`.

Example commands (install the selected WSGI server separately):

```powershell
waitress-serve --listen=127.0.0.1:8000 run:app
```

```bash
gunicorn --workers 2 --bind 127.0.0.1:8000 run:app
```

Choose worker count based on available resources and perform load testing. Do not assume these example values are optimal.

## 5. Reverse proxy and HTTPS

Place the WSGI server behind a maintained reverse proxy or load balancer that:

- Terminates HTTPS using valid certificates.
- Redirects HTTP to HTTPS.
- Restricts access to the application listener.
- Sets forwarding headers consistently.
- Applies request-size and connection limits.
- Does not permit untrusted clients to spoof proxy headers.

The current application does not configure a trusted-proxy middleware in the inspected source. If deployed behind a proxy, configure proxy trust explicitly and narrowly for the exact number of trusted proxy hops. Never trust forwarded headers from arbitrary clients.

`SESSION_COOKIE_SECURE` is forced on in production. Therefore, production access must use HTTPS.

## 6. Database

The current database is SQLite, with its path configured through `DATABASE` in `config.py`.

Operational requirements:

- Persist the database file on durable storage.
- Restrict filesystem permissions to the application service identity.
- Back up the database on a defined schedule.
- Test backup restoration.
- Avoid copying the database while a write is in progress unless using a SQLite-consistent backup procedure.
- Monitor disk capacity.
- Do not expose the database file through the web server's static directory.

The database migration code uses `PRAGMA user_version` and rejects a database schema version newer than the application supports. Back up the database before upgrading the application.

The current schema version is `1`. Future schema changes must increment and test the schema migration deliberately.

## 7. Network egress for website analysis

The website analyzer makes outbound HTTP(S) requests. Its current safeguards include:

- DNS A and AAAA lookups with a bounded total DNS deadline.
- Rejection of non-global IP addresses.
- Pinned-IP connections.
- TLS certificate verification and hostname/SNI preservation.
- Disabled proxy inheritance.
- Disabled automatic redirects.
- Request timeout.
- A maximum inspected response body of 1,000,000 bytes.
- Response and session cleanup.

Production network policy should additionally restrict outbound traffic where practical, monitor egress, and consider abuse controls. Application-level URL validation is not a replacement for network-layer egress controls.

## 8. Logging and monitoring

Before production use, define:

- Where application and WSGI logs are stored.
- Log rotation and retention.
- Alerting for repeated login failures, rate-limit errors, DNS failures, TLS errors, and application exceptions.
- Monitoring for CPU, memory, disk, SQLite locks, and Redis health.
- Incident response and credential rotation procedures.

Avoid logging passwords, password hashes, session cookies, full confidential email bodies, or other sensitive submitted content.

## 9. Production readiness checklist

- [ ] `PHISHGUARD_ENV=production`.
- [ ] Strong unique `SECRET_KEY` configured.
- [ ] Dedicated username and password hash configured.
- [ ] `.env` and other secrets excluded from Git and web access.
- [ ] Redis server deployed privately and reachable.
- [ ] `RATELIMIT_STORAGE_URI` points to persistent Redis storage.
- [ ] Production WSGI server configured.
- [ ] HTTPS and reverse proxy configured.
- [ ] Trusted proxy handling configured only for known proxy hops.
- [ ] Application listener is not publicly exposed directly.
- [ ] Database directory has restricted permissions and durable storage.
- [ ] Backup and restore procedure tested.
- [ ] Logging, monitoring, and alerting configured.
- [ ] Dependencies reviewed and patched.
- [ ] Full automated test suite passes in the deployment build.
- [ ] Security review and deployment smoke tests completed.

## 10. Known deployment limitations

- Redis-backed rate limiting requires a separate Redis server.
- SQLite is the configured database; no PostgreSQL or other production database adapter is included in the inspected source.
- The `/health` endpoint reports application status only; it does not test Redis, database writes, or outbound network dependencies.
- The app is designed around a single configured login identity.
- The inspected code does not include a deployment-specific proxy trust configuration.
- Production deployment, load testing, backup restoration, and external penetration testing must be completed separately.
