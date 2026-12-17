"""Upgrade the default NetGuard database without starting the application."""

import argparse

from database import get_connection, init_db


def recover_admin(username: str) -> None:
    with get_connection() as con:
        con.execute("BEGIN IMMEDIATE")
        if con.execute("SELECT 1 FROM users WHERE role='administrator'").fetchone():
            raise ValueError("An administrator already exists")
        row = con.execute("SELECT id FROM users WHERE username=?", (username,)).fetchall()
        if len(row) != 1:
            raise ValueError("Select one existing local account")
        con.execute("UPDATE users SET role='administrator' WHERE id=?", (row[0][0],))
        con.execute("""INSERT INTO audit_events(action,resource_type,resource_id,outcome)
                       VALUES('local_admin_recovery','user',?,'success')""", (row[0][0],))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--recover-admin", metavar="USERNAME")
    args = parser.parse_args()
    init_db()
    if args.recover_admin:
        try:
            recover_admin(args.recover_admin)
        except ValueError as exc:
            parser.error(str(exc))
    print("NetGuard database schema is up to date.")
