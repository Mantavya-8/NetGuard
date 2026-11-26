"""Run the one-time inventory backfill after upgrading an existing database."""

from database import backfill_inventory, init_db


if __name__ == "__main__":
    init_db()
    print(f"Backfilled inventory for completed scans: {backfill_inventory()}")
