import os

from flask import Flask

from config import Config
from app.database import init_db


def create_app():

    app = Flask(__name__)

    app.config.from_object(Config)

    os.makedirs(
        os.path.dirname(app.config["DATABASE"]),
        exist_ok=True
    )

    from app.routes import main

    app.register_blueprint(main)

    init_db(app)

    return app