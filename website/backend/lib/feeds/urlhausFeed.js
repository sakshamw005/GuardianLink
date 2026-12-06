// URLhaus by abuse.ch — malware distribution URLs
// Docs: https://urlhaus.abuse.ch/api/
const fs = require('fs');
const path = require('path');
const { downloadFeed } = require('./feedDownloader');
const { bulkInsertUrls, updateFeedMetadata } = require('../storage/feedStore');

const CACHE_FILE = path.join(__dirname, '../../data/feeds/urlhaus.csv');

async function refresh(useFullDump = false) {
  const authKey = process.env.ABUSECH_AUTH_KEY;

  if (!authKey) {
    if (fs.existsSync(CACHE_FILE)) {
      const raw = fs.readFileSync(CACHE_FILE, 'utf8');
      const rows = parseUrlhausCsv(raw);
      const count = bulkInsertUrls(rows);
      updateFeedMetadata('urlhaus', { success: true, count });
      return count;
    }
    // Skip silently when ABUSECH_AUTH_KEY is unset
    return 0;
  }

  const endpoint = useFullDump ? 'online.csv' : 'recent.csv';
  const url = `https://urlhaus-api.abuse.ch/v2/files/exports/${encodeURIComponent(authKey)}/${endpoint}`;

  try {
    const raw = await downloadFeed(url, 'urlhaus.csv', { timeoutMs: 60000 });
    const rows = parseUrlhausCsv(raw);
    const count = bulkInsertUrls(rows);
    updateFeedMetadata('urlhaus', { success: true, count });
    console.log(`[URLhaus] Inserted ${count} records`);
    return count;
  } catch (err) {
    updateFeedMetadata('urlhaus', { success: false, error: err.message });
    throw err;
  }
}

function parseUrlhausCsv(raw) {
  const rows = [];
  const lines = raw.split('\n');
  
  for (const line of lines) {
    // Skip comments and header
    if (line.startsWith('#') || line.startsWith('id,') || !line.trim()) continue;
    
    // CSV format: id, dateadded, url, url_status, last_online, threat, tags, urlhaus_link, reporter
    const parts = parseCsvLine(line);
    if (parts.length < 6) continue;
    
    const [id, dateadded, url, url_status, last_online, threat] = parts;
    
    if (!url || !url.startsWith('http')) continue;
    
    // Only include active or recently offline URLs
    if (url_status === 'online' || url_status === 'unknown') {
      rows.push({
        url: url.trim(),
        source: 'urlhaus',
        threat_type: mapThreatType(threat),
        confidence: url_status === 'online' ? 1.0 : 0.8,
        first_seen: dateadded,
        last_seen: last_online || dateadded
      });
    }
  }
  
  return rows;
}

function mapThreatType(threat) {
  if (!threat) return 'malware';
  const t = threat.toLowerCase();
  if (t.includes('phish')) return 'phishing';
  if (t.includes('malware') || t.includes('trojan') || t.includes('botnet')) return 'malware';
  if (t.includes('spam')) return 'spam';
  return 'malware';
}

// Basic CSV line parser (handles quoted fields)
function parseCsvLine(line) {
  const result = [];
  let current = '';
  let inQuotes = false;
  
  for (let i = 0; i < line.length; i++) {
    if (line[i] === '"') {
      inQuotes = !inQuotes;
    } else if (line[i] === ',' && !inQuotes) {
      result.push(current.trim());
      current = '';
    } else {
      current += line[i];
    }
  }
  result.push(current.trim());
  return result;
}

module.exports = { refresh };
