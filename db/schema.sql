-- Fictional "Company X" security data, matching the policy corpus.
-- Dates are ISO text: 'YYYY-MM-DD', or 'YYYY-MM-DD HH:MM' for incident times.
PRAGMA foreign_keys = ON;

CREATE TABLE accounts (
    account_id             INTEGER PRIMARY KEY,
    username               TEXT NOT NULL UNIQUE,
    full_name              TEXT NOT NULL,
    department             TEXT NOT NULL,
    account_type           TEXT NOT NULL CHECK (account_type IN ('employee', 'contractor', 'service')),
    privilege_level        TEXT NOT NULL CHECK (privilege_level IN ('standard', 'admin')),
    status                 TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    manager_id             INTEGER REFERENCES accounts (account_id),
    last_login             TEXT NOT NULL,
    password_changed_on    TEXT NOT NULL,
    privileges_reviewed_on TEXT NOT NULL,
    expires_on             TEXT  -- NULL = no expiration date set
);

CREATE TABLE assets (
    asset_id         INTEGER PRIMARY KEY,
    hostname         TEXT NOT NULL UNIQUE,
    asset_type       TEXT NOT NULL CHECK (asset_type IN ('server', 'laptop', 'network', 'database')),
    platform         TEXT NOT NULL,
    criticality      TEXT NOT NULL CHECK (criticality IN ('low', 'medium', 'high', 'critical')),
    internet_facing  INTEGER NOT NULL CHECK (internet_facing IN (0, 1)),
    owner_id         INTEGER NOT NULL REFERENCES accounts (account_id),
    last_scanned_on  TEXT NOT NULL,  -- vulnerability scan
    last_patched_on  TEXT NOT NULL,
    last_backup_on   TEXT            -- NULL = never backed up
);

CREATE TABLE incidents (
    incident_id         TEXT PRIMARY KEY,  -- 'INC-001'
    title               TEXT NOT NULL,
    category            TEXT NOT NULL CHECK (category IN
                            ('malware', 'phishing', 'unauthorized_access', 'exploitation', 'data_exposure', 'lost_device')),
    severity            TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status              TEXT NOT NULL CHECK (status IN ('open', 'contained', 'resolved')),
    asset_id            INTEGER NOT NULL REFERENCES assets (asset_id),
    involved_account_id INTEGER REFERENCES accounts (account_id),
    reported_by         INTEGER NOT NULL REFERENCES accounts (account_id),
    cve_id              TEXT,  -- set when a known vulnerability was used
    occurred_at         TEXT NOT NULL,
    detected_at         TEXT NOT NULL,
    reported_at         TEXT NOT NULL,
    contained_at        TEXT,
    resolved_at         TEXT,
    description         TEXT NOT NULL,
    CHECK (occurred_at <= detected_at AND detected_at <= reported_at)
);

CREATE INDEX idx_assets_owner ON assets (owner_id);
CREATE INDEX idx_incidents_asset ON incidents (asset_id);
