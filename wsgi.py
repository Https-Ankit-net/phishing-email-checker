"""gunicorn --bind 127.0.0.1:3021 wsgi:app"""
from phishlens.web import create_app

app = create_app()
