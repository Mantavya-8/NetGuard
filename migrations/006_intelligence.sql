CREATE TABLE IF NOT EXISTS cve_intelligence (
    cve_id TEXT PRIMARY KEY, description TEXT, cvss REAL, cvss_vector TEXT,
    cwe TEXT, affected_products TEXT NOT NULL DEFAULT '[]', references_json TEXT NOT NULL DEFAULT '[]',
    published_at TEXT, modified_at TEXT, fetched_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cpe_intelligence_cache (
    cpe TEXT PRIMARY KEY, cve_id TEXT, cvss REAL, fetched_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS epss_intelligence (
    cve_id TEXT PRIMARY KEY, score REAL, percentile REAL, score_date TEXT, fetched_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kev_intelligence (
    cve_id TEXT PRIMARY KEY, date_added TEXT, required_action TEXT, due_date TEXT,
    ransomware_use TEXT, fetched_at TEXT NOT NULL
);
