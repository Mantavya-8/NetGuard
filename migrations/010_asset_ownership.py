import sqlite3


def apply(connection: sqlite3.Connection) -> None:
    asset_columns = {row[1] for row in connection.execute("PRAGMA table_info(assets)")}
    if "owner_id" not in asset_columns:
        connection.execute("ALTER TABLE assets ADD COLUMN owner_id INTEGER REFERENCES users(id)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_assets_owner ON assets(owner_id)")
