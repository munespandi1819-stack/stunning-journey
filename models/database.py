"""Shared SQLAlchemy instance.

Kept in its own module so that models and the application factory can both
import the same ``db`` object without creating a circular import.
"""

from flask_sqlalchemy import SQLAlchemy

# Single, shared SQLAlchemy handle used across the whole application.
db = SQLAlchemy()
