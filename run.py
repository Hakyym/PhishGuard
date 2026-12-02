import os

from app import create_app


app = create_app()


if __name__ == "__main__":
    environment = os.environ.get("PHISHGUARD_ENV", "development").lower()
    if environment == "production":
        raise RuntimeError(
            "Do not use Flask's development server in production. "
            "Run the application with a production WSGI server and configure "
            "a persistent rate-limit backend."
        )

    debug_enabled = os.environ.get("PHISHGUARD_DEBUG", "false").lower() == "true"
    app.run(
        host=os.environ.get("PHISHGUARD_HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "5000")),
        debug=debug_enabled,
    )
