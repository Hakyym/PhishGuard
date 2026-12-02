# PhishGuard deployment notes

## Development

Use the Flask development server only for local development. Keep the default
host bound to `127.0.0.1` unless you have a deliberate reason to expose it.

## Production requirements

Before production deployment:

- Set a long, randomly generated `SECRET_KEY`.
- Set `PHISHGUARD_ENV=production`.
- Configure `PHISHGUARD_USERNAME` and `PHISHGUARD_PASSWORD_HASH`.
- Set `RATELIMIT_STORAGE_URI` to a persistent shared backend, for example
  `redis://localhost:6379/0`. The `memory://` backend is development-only and
  does not share counters between worker processes or survive restarts.
- Serve the application through a production WSGI server behind correctly
  configured HTTPS termination. Do not use `python run.py` in production.
- Ensure the reverse proxy is configured so client IP addresses used for rate
  limiting cannot be spoofed. Configure trusted proxy handling deliberately.
- Back up the SQLite database and restrict filesystem permissions. For
  multi-process or higher-volume deployments, evaluate a server database.

The pinned `requirements.txt` records the exact package versions installed in
the development virtual environment when this update was prepared. Re-test the
full suite whenever dependencies are intentionally upgraded.
