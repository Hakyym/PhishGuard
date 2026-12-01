PHISHGUARD SECURITY UPDATE — CSRF, SECRET KEY AND SECURITY HEADERS

Included replacement files:
- config.py
- app/__init__.py
- run.py
- requirements.txt
- app/templates/url_scanner.html
- app/templates/email_analyzer.html
- app/templates/website_analyzer.html

IMPORTANT
1. Make a fresh backup of your current project before replacing files.
2. Copy these files into the matching locations in C:\PhishGuard, replacing the existing files.
3. Keep your existing routes.py, database.py, engines, tests and all other files.
4. In the activated project virtual environment, run:
   python -m pip install -r requirements.txt
5. For normal local development, start with:
   python run.py

The application uses a randomly generated temporary secret key in development if
SECRET_KEY is not set. This means sessions and CSRF tokens are invalidated when
the application restarts. For production, set PHISHGUARD_ENV=production and set
a strong persistent SECRET_KEY environment variable. The application refuses to
start in production without SECRET_KEY. Debug mode is disabled by default.

CSRF is enabled by default. Existing automated tests using TESTING=True retain
their previous behavior unless they explicitly enable WTF_CSRF_ENABLED.

This update does NOT add user authentication or rate limiting. Keep the app bound
to 127.0.0.1 for a local demonstration. Do not expose it to the public internet
until authentication, rate limiting, HTTPS deployment and access controls have
been implemented and tested.
