// PhishTank — human-verified phishing URLs
// Register at https://phishtank.org for a free API key
// Without key: use the public CSV dump (slower refresh)
const { downloadFeed } = require('./feedDownloader');
const { bulkInsertUrls, updateFeedMetadata } = require('../storage/feedStore');

async function refresh() {
  const apiKey = process.env.PHISHTANK_API_KEY;
  
  // Public CSV dump — no key needed, updates hourly
  // With key you get higher rate limits for the JSON API
  const url = apiKey
    ? `http://data.phishtank.com/data/${apiKey}/online-valid.csv`
    : 'http://data.phishtank.com/data/online-valid.csv';
  
  try {
    const raw = await downloadFeed(url, 'phishtank.csv', { timeoutMs: 120000 });
    const rows = parsePhishTankCsv(raw);
    const count = bulkInsertUrls(rows);
    updateFeedMetadata('phishtank', { success: true, count });
    console.log(`[PhishTank] Inserted ${count} records`);
    return count;
  } catch (err) {
    updateFeedMetadata('phishtank', { success: false, error: err.message });
    throw err;
  }
}

function parsePhishTankCsv(raw) {
  const rows = [];
  const lines = raw.split('\n');
  
  // Header: phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target
  for (let i = 1; i < lines.length; i++) {
    const parts = lines[i].split(',');
    if (parts.length < 7) continue;
    
    const url = parts[1]?.replace(/"/g, '').trim();
    const verified = parts[4]?.trim() === 'yes';
    const online = parts[6]?.trim() === 'yes';
    const submissionTime = parts[3]?.trim();
    
    if (!url || !url.startsWith('http')) continue;
    
    rows.push({
      url,
      source: 'phishtank',
      threat_type: 'phishing',
      confidence: verified ? 1.0 : 0.7,
      first_seen: submissionTime,
      last_seen: submissionTime
    });
  }
  
  return rows;
}

module.exports = { refresh };
