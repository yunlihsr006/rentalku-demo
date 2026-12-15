"""WSGI entry point for Waitress (Windows-friendly production server)."""
from app import app, init_db, backup_database

init_db()
backup_database()
