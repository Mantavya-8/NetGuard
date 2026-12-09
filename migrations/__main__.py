"""Upgrade the default NetGuard database without starting the application."""

from database import init_db


if __name__ == "__main__":
    init_db()
    print("NetGuard database schema is up to date.")
