const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const DB_PATH = path.join(__dirname, '../../data/feeds/intelligence.db');

// Ensure directory exists
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });

let db;

function getDb() {
  if (!db) {
    db = new Database(DB_PATH);
    db.pragma('journal_mode = WAL');   // critical for concurrent reads
    db.pragma('synchronous = NORMAL'); // faster writes, safe with WAL
    db.pragma('cache_size = -32000'); // 32MB cache
    
    // Run schema
    const schema = fs.readFileSync(
      path.join(__dirname, 'schema.sql'), 'utf8'
    );
    db.exec(schema);
  }
  return db;
}

function canonicalizeUrl(url) {
  try {
    const u = new URL(url.startsWith('http') ? url : `https://${url}`);
    // Lowercase hostname, remove trailing slash, remove default ports
    return `${u.protocol}//${u.hostname.toLowerCase()}${u.pathname.replace(/\/$/, '') || '/'}${u.search}`;
  } catch {
    return url.toLowerCase().trim();
  }
}

function hashUrl(url) {
  return crypto.createHash('sha256').update(canonicalizeUrl(url)).digest('hex');
}

// ─── URL Lookups ───────────────────────────────────────────────

function isUrlBlocked(url) {
  const db = getDb();
  const hash = hashUrl(url);
  
  const byHash = db.prepare(
    `SELECT source, threat_type, confidence FROM blocked_urls 
     WHERE url_hash = ? AND active = 1 LIMIT 1`
  ).get(hash);
  
  if (byHash) return { blocked: true, matchType: 'exact_url', ...byHash };
  
  // Domain-level check
  let domain;
  try {
    domain = new URL(url.startsWith('http') ? url : `https://${url}`).hostname.toLowerCase();
  } catch { return null; }
  
  const byDomain = db.prepare(
    `SELECT source, threat_type, confidence FROM blocked_domains 
     WHERE domain = ? AND active = 1 LIMIT 1`
  ).get(domain);
  
  if (byDomain) return { blocked: true, matchType: 'domain', ...byDomain };
  
  return null;
}

function isIpBlocked(ip) {
  const db = getDb();
  // For exact IP match first (most common case)
  const exact = db.prepare(
    `SELECT source, threat_type FROM blocked_ips 
     WHERE cidr = ? AND active = 1 LIMIT 1`
  ).get(ip);
  
  if (exact) return { blocked: true, ...exact };
  
  // CIDR range check — convert IP to integer for comparison
  const ipInt = ipToInt(ip);
  if (!ipInt) return null;
  
  const ranges = db.prepare(
    `SELECT cidr, source, threat_type, ip_start, ip_end 
     FROM blocked_ips WHERE active = 1`
  ).all();
  
  for (const range of ranges) {
    const start = ipToInt(range.ip_start);
    const end = ipToInt(range.ip_end);
    if (start && end && ipInt >= start && ipInt <= end) {
      return { blocked: true, source: range.source, threat_type: range.threat_type };
    }
  }
  
  return null;
}

function ipToInt(ip) {
  try {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some(p => isNaN(p) || p < 0 || p > 255)) return null;
    return parts.reduce((acc, octet) => (acc << 8) | octet, 0) >>> 0;
  } catch { return null; }
}

function cidrToRange(cidr) {
  try {
    const [ip, bits] = cidr.split('/');
    const mask = bits ? parseInt(bits) : 32;
    const ipInt = ipToInt(ip);
    if (!ipInt) return null;
    const start = (ipInt & (~0 << (32 - mask))) >>> 0;
    const end = (start | ((1 << (32 - mask)) - 1)) >>> 0;
    return {
      start: intToIp(start),
      end: intToIp(end)
    };
  } catch { return null; }
}

function intToIp(int) {
  return [
    (int >>> 24) & 255,
    (int >>> 16) & 255,
    (int >>> 8) & 255,
    int & 255
  ].join('.');
}

// ─── Bulk Insert (used by feed parsers) ───────────────────────

function bulkInsertUrls(rows) {
  // rows: [{ url, domain, source, threat_type, confidence, first_seen, last_seen }]
  const db = getDb();
  const insert = db.prepare(`
    INSERT OR REPLACE INTO blocked_urls 
      (url, url_hash, domain, source, threat_type, confidence, first_seen, last_seen, added_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
  `);
  
  const insertMany = db.transaction((rows) => {
    for (const row of rows) {
      insert.run(
        canonicalizeUrl(row.url),
        hashUrl(row.url),
        row.domain || extractDomain(row.url),
        row.source,
        row.threat_type || 'unknown',
        row.confidence || 1.0,
        row.first_seen || null,
        row.last_seen || null
      );
    }
  });
  
  insertMany(rows);
  return rows.length;
}

function bulkInsertDomains(rows) {
  const db = getDb();
  const insert = db.prepare(`
    INSERT OR REPLACE INTO blocked_domains (domain, source, threat_type, confidence, added_at)
    VALUES (?, ?, ?, ?, datetime('now'))
  `);
  
  const insertMany = db.transaction((rows) => {
    for (const row of rows) {
      insert.run(row.domain, row.source, row.threat_type || 'unknown', row.confidence || 1.0);
    }
  });
  
  insertMany(rows);
  return rows.length;
}

function bulkInsertIps(rows) {
  // rows: [{ cidr, source, threat_type }]
  const db = getDb();
  const insert = db.prepare(`
    INSERT OR REPLACE INTO blocked_ips (cidr, ip_start, ip_end, source, threat_type, added_at)
    VALUES (?, ?, ?, ?, ?, datetime('now'))
  `);
  
  const insertMany = db.transaction((rows) => {
    for (const row of rows) {
      const range = cidrToRange(row.cidr);
      if (!range) continue;
      insert.run(row.cidr, range.start, range.end, row.source, row.threat_type || 'unknown');
    }
  });
  
  insertMany(rows);
  return rows.length;
}

function updateFeedMetadata(feedName, { success, count, error } = {}) {
  const db = getDb();
  const now = new Date().toISOString();
  
  if (success) {
    db.prepare(`
      INSERT OR REPLACE INTO feed_metadata (feed_name, last_fetched, last_success, record_count)
      VALUES (?, ?, ?, ?)
    `).run(feedName, now, now, count || 0);
  } else {
    db.prepare(`
      INSERT INTO feed_metadata (feed_name, last_fetched, error_count, last_error)
      VALUES (?, ?, 1, ?)
      ON CONFLICT(feed_name) DO UPDATE SET
        last_fetched = excluded.last_fetched,
        error_count = error_count + 1,
        last_error = excluded.last_error
    `).run(feedName, now, error || 'unknown');
  }
}

function getFeedStats() {
  const db = getDb();
  return {
    urls: db.prepare('SELECT COUNT(*) as c FROM blocked_urls WHERE active = 1').get().c,
    domains: db.prepare('SELECT COUNT(*) as c FROM blocked_domains WHERE active = 1').get().c,
    ips: db.prepare('SELECT COUNT(*) as c FROM blocked_ips WHERE active = 1').get().c,
    feeds: db.prepare('SELECT * FROM feed_metadata').all()
  };
}

function getFeedMetadata(feedName) {
  const db = getDb();
  return db.prepare('SELECT * FROM feed_metadata WHERE feed_name = ?').get(feedName) || null;
}

function isFeedStale(feedName, maxAgeMs = 6 * 60 * 60 * 1000) {
  const db = getDb();
  const row = getFeedMetadata(feedName);
  if (!row || !row.last_success || !row.record_count) return true;
  const ageMs = Date.now() - new Date(row.last_success).getTime();
  if (!Number.isFinite(ageMs) || ageMs > maxAgeMs) return true;

  // Also ensure underlying table is non-empty (fast O(1) EXISTS check)
  if (feedName.startsWith('spamhaus_')) {
    const hasIp = db.prepare('SELECT 1 FROM blocked_ips WHERE active = 1 LIMIT 1').get();
    return !hasIp;
  }
  const hasUrl = db.prepare('SELECT 1 FROM blocked_urls WHERE active = 1 LIMIT 1').get();
  return !hasUrl;
}

function extractDomain(url) {
  try {
    return new URL(url.startsWith('http') ? url : `https://${url}`).hostname.toLowerCase();
  } catch { return ''; }
}

module.exports = {
  isUrlBlocked,
  isIpBlocked,
  bulkInsertUrls,
  bulkInsertDomains,
  bulkInsertIps,
  updateFeedMetadata,
  getFeedStats,
  getFeedMetadata,
  isFeedStale,
  cidrToRange
};
