import os


class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "change-me")
    APP_HOST = os.getenv("APP_HOST", "0.0.0.0")
    APP_PORT = int(os.getenv("APP_PORT", "5000"))
    AUTH_LOG_PATH = os.getenv("AUTH_LOG_PATH", "/var/log/auth.log")
