-- URL-based blocklist (URLhaus, PhishTank, OpenPhish)
CREATE TABLE IF NOT EXISTS blocked_urls (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  url         TEXT NOT NULL,
  url_hash    TEXT NOT NULL,          -- SHA256 of canonicalized URL
  domain      TEXT NOT NULL,
  source      TEXT NOT NULL,          -- 'urlhaus' | 'phishtank' | 'openphish'
  threat_type TEXT,                   -- 'malware' | 'phishing' | 'spam'
  confidence  REAL DEFAULT 1.0,       -- 0.0–1.0
  first_seen  TEXT,
  last_seen   TEXT,
  added_at    TEXT NOT NULL DEFAULT (datetime('now')),
  active      INTEGER DEFAULT 1
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_blocked_urls_hash
  ON blocked_urls(url_hash);

CREATE INDEX IF NOT EXISTS idx_blocked_urls_domain
  ON blocked_urls(domain);

-- Domain-level blocks (when full URL isn't known but domain is bad)
CREATE TABLE IF NOT EXISTS blocked_domains (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  domain      TEXT NOT NULL UNIQUE,
  source      TEXT NOT NULL,
  threat_type TEXT,
  confidence  REAL DEFAULT 1.0,
  added_at    TEXT NOT NULL DEFAULT (datetime('now')),
  active      INTEGER DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_blocked_domains_domain
  ON blocked_domains(domain);

-- IP/CIDR reputation (Spamhaus, FireHOL)
CREATE TABLE IF NOT EXISTS blocked_ips (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  cidr        TEXT NOT NULL UNIQUE,   -- '192.168.1.0/24' or single IP
  ip_start    TEXT NOT NULL,          -- for range queries
  ip_end      TEXT NOT NULL,
  source      TEXT NOT NULL,
  threat_type TEXT,
  added_at    TEXT NOT NULL DEFAULT (datetime('now')),
  active      INTEGER DEFAULT 1
);

-- Feed metadata (track when each feed was last refreshed)
CREATE TABLE IF NOT EXISTS feed_metadata (
  feed_name   TEXT PRIMARY KEY,
  last_fetched TEXT,
  last_success TEXT,
  record_count INTEGER DEFAULT 0,
  error_count  INTEGER DEFAULT 0,
  last_error   TEXT
);
