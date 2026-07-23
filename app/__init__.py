from flask import Flask

from app.config import Config
from app.routes import main_bp


def create_app(config_class: type[Config] = Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_class)
    app.register_blueprint(main_bp)
    return app
