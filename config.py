import os


class Config:

    SECRET_KEY = os.environ.get(
        "SECRET_KEY",
        "phishguard-development-only-key"
    )

    MAX_CONTENT_LENGTH = 1 * 1024 * 1024

    DATABASE = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "instance",
        "phishguard.db"
    )