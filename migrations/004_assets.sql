CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_uid TEXT NOT NULL UNIQUE,
    identity_key TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    hostname TEXT,
    domain_name TEXT,
    primary_ip TEXT,
    mac_address TEXT,
    os_name TEXT,
    os_confidence TEXT,
    owner TEXT,
    department TEXT,
    asset_group TEXT,
    tags TEXT NOT NULL DEFAULT '[]',
    criticality INTEGER NOT NULL DEFAULT 3,
    internet_exposed INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    last_successful_scan TEXT,
    vulnerability_count INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL DEFAULT 'unknown',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS asset_identifiers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    UNIQUE(kind, value)
);

CREATE TABLE IF NOT EXISTS asset_services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host TEXT, port INTEGER, protocol TEXT, service TEXT,
    product TEXT, version TEXT, cpe TEXT, observed_at TEXT NOT NULL,
    UNIQUE(asset_id, scan_id, port, protocol, service)
);

CREATE INDEX IF NOT EXISTS idx_assets_risk ON assets(risk_level, criticality);

CREATE INDEX IF NOT EXISTS idx_asset_services_asset ON asset_services(asset_id, observed_at);
