// Spamhaus DROP and EDROP — IP reputation lists
// https://www.spamhaus.org/drop/
const { downloadFeed } = require('./feedDownloader');
const { bulkInsertIps, updateFeedMetadata } = require('../storage/feedStore');

const FEEDS = {
  drop: 'https://www.spamhaus.org/drop/drop.txt',
  edrop: 'https://www.spamhaus.org/drop/edrop.txt'
};

async function refresh() {
  let total = 0;
  
  for (const [name, url] of Object.entries(FEEDS)) {
    try {
      const raw = await downloadFeed(url, `spamhaus_${name}.txt`);
      const rows = parseSpamhausDropList(raw, `spamhaus_${name}`);
      const count = bulkInsertIps(rows);
      updateFeedMetadata(`spamhaus_${name}`, { success: true, count });
      console.log(`[Spamhaus ${name.toUpperCase()}] Inserted ${count} records`);
      total += count;
    } catch (err) {
      updateFeedMetadata(`spamhaus_${name}`, { success: false, error: err.message });
    }
  }
  
  return total;
}

function parseSpamhausDropList(raw, source) {
  const rows = [];
  
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith(';')) continue; // comments start with ;
    
    // Format: "1.10.16.0/20 ; SBL###"
    const cidr = trimmed.split(';')[0].trim();
    
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2}$/.test(cidr)) {
      rows.push({
        cidr,
        source,
        threat_type: 'compromised_ip'
      });
    }
  }
  
  return rows;
}

module.exports = { refresh };
