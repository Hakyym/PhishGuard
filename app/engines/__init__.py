from flask import Flask


def create_app():
    app = Flask(__name__)

    app.config["SECRET_KEY"] = "phishguard-development-key"
    app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024

    from app.routes import main

    app.register_blueprint(main)

    return app