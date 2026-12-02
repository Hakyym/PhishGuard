PHISHGUARD AUTHENTICATION AND RATE-LIMITING UPDATE

1. Copy the updated files into the matching locations in your existing C:\PhishGuard project.
2. Install the new rate-limiting dependency from the activated virtual environment:
   pip install -r requirements.txt
3. Copy .env.example to .env in C:\PhishGuard.
4. Generate a password hash from the activated virtual environment:
   python -c "from werkzeug.security import generate_password_hash; print(generate_password_hash('YOUR-STRONG-PASSWORD'))"
5. Open .env and set:
   SECRET_KEY=<a long random secret>
   PHISHGUARD_USERNAME=<your chosen username>
   PHISHGUARD_PASSWORD_HASH=<the generated hash>
   PHISHGUARD_ENV=development
6. Do not put your real password in .env. Store only the generated password hash.
7. Keep .env private. It is excluded by .gitignore.
8. Start the application with: python run.py
9. Open http://127.0.0.1:5000 and sign in.

SECURITY CONTROLS
- Single-user session authentication protects the dashboard, scanners, history, details and PDF exports.
- /login and /health remain public. Logout requires a CSRF-protected POST.
- Login attempts are limited to 5 per minute per client IP.
- URL and email analysis are limited to 20 requests per hour; website analysis is limited to 10 per hour.
- Other endpoints use a default limit of 120 requests per hour.
- Rate-limit storage uses in-memory storage. Limits reset when the process restarts and are not shared between multiple worker processes. For a multi-worker deployment, configure a shared Redis storage backend.
- CSRF protection, security headers, secure session-cookie settings and HTML no-store caching remain enabled.

IMPORTANT
- Do not expose this development instance directly to the public internet.
- For production, set PHISHGUARD_ENV=production, use HTTPS, set a persistent random SECRET_KEY, and configure secure deployment infrastructure.
- Keep the application bound to 127.0.0.1 unless it is deployed behind a properly configured trusted reverse proxy and firewall.
