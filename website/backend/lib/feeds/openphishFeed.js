// OpenPhish — ML-detected phishing, no API key needed
// https://openphish.com/
const { downloadFeed } = require('./feedDownloader');
const { bulkInsertUrls, updateFeedMetadata } = require('../storage/feedStore');

async function refresh() {
  // Free tier: https://openphish.com/feed.txt (updates every 12h)
  const url = 'https://openphish.com/feed.txt';
  
  try {
    const raw = await downloadFeed(url, 'openphish.txt', { timeoutMs: 30000 });
    const rows = parseOpenPhish(raw);
    const count = bulkInsertUrls(rows);
    updateFeedMetadata('openphish', { success: true, count });
    console.log(`[OpenPhish] Inserted ${count} records`);
    return count;
  } catch (err) {
    updateFeedMetadata('openphish', { success: false, error: err.message });
    throw err;
  }
}

function parseOpenPhish(raw) {
  return raw.split('\n')
    .map(line => line.trim())
    .filter(line => line.startsWith('http'))
    .map(url => ({
      url,
      source: 'openphish',
      threat_type: 'phishing',
      confidence: 0.85
    }));
}

module.exports = { refresh };
