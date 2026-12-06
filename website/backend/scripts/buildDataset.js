const fs = require('fs');
const path = require('path');
const fetch = require('node-fetch');
const { extractFeatures, featuresToArray, getFeatureNames } = require('../ml/features/urlFeatureExtractor');

const FEEDS_DIR = path.join(__dirname, '../data/feeds');
const TRANCO_CSV_PATH = path.join(__dirname, '../data/tranco_top_domains.csv');
const OUTPUT_CSV_PATH = path.join(__dirname, '../ml/data/training_dataset.csv');

async function downloadSafeDomains() {
  if (fs.existsSync(TRANCO_CSV_PATH)) {
    console.log('ℹ️ Safe domains list already exists.');
    return;
  }

  console.log('Downloading safe domains list...');
  const url = 'https://raw.githubusercontent.com/opendns/public-domain-lists/master/opendns-top-domains.txt';
  const res = await fetch(url);
  if (!res.ok) throw new Error(`Failed to download safe domains: ${res.statusText}`);

  const text = await res.text();
  fs.writeFileSync(TRANCO_CSV_PATH, text, 'utf8');
  console.log('✓ Safe domains list downloaded.');
}

async function buildDataset() {
  await downloadSafeDomains();

  const rows = []; // { url, label }

  // 1. Load PhishTank + OpenPhish phishing URLs (label 1)
  const phishtankPath = path.join(FEEDS_DIR, 'phishtank.csv');
  let phishCount = 0;
  if (fs.existsSync(phishtankPath)) {
    console.log('Loading PhishTank...');
    const phishtankCsv = fs.readFileSync(phishtankPath, 'utf8');
    const lines = phishtankCsv.split('\n').slice(1);
    for (const line of lines) {
      const url = line.split(',')[1]?.replace(/"/g, '').trim();
      if (url?.startsWith('http')) {
        rows.push({ url, label: 1 }); // 1 = phishing
        phishCount++;
        if (phishCount >= 20000) break;
      }
    }
    console.log(`  Loaded ${phishCount} PhishTank phishing URLs`);
  } else {
    console.warn('⚠️ PhishTank feed not found. Run feed refresh first!');
  }

  const openphishPath = path.join(FEEDS_DIR, 'openphish.txt');
  if (fs.existsSync(openphishPath)) {
    const openphishLines = fs.readFileSync(openphishPath, 'utf8').split('\n');
    let opCount = 0;
    for (const line of openphishLines) {
      const url = line.trim();
      if (url.startsWith('http')) {
        rows.push({ url, label: 1 });
        opCount++;
      }
    }
    console.log(`  Loaded ${opCount} OpenPhish phishing URLs`);
  }

  // 2. Load URLhaus malware URLs (label 2), supplemented by rules.json malware blacklist
  const urlhausPath = path.join(FEEDS_DIR, 'urlhaus.csv');
  let malwareCount = 0;
  if (fs.existsSync(urlhausPath)) {
    console.log('Loading URLhaus...');
    const urlhausCsv = fs.readFileSync(urlhausPath, 'utf8');
    const lines = urlhausCsv.split('\n');
    for (const line of lines) {
      if (line.startsWith('#') || line.startsWith('id')) continue;
      const parts = line.split(',');
      const url = parts[2]?.replace(/"/g, '').trim();
      if (url?.startsWith('http')) {
        rows.push({ url, label: 2 }); // 2 = malware
        malwareCount++;
        if (malwareCount >= 20000) break;
      }
    }
    console.log(`  Loaded ${malwareCount} URLhaus malware URLs`);
  } else {
    console.warn('⚠️ urlhaus.csv not found (ABUSECH_AUTH_KEY required for live download); loading malware URLs from rules.json...');
  }

  const rulesPath = path.join(__dirname, '../data/rules.json');
  if (fs.existsSync(rulesPath)) {
    try {
      const rules = JSON.parse(fs.readFileSync(rulesPath, 'utf8'));
      let ruleMalwareCount = 0;
      for (const entry of rules.entries || []) {
        if (entry.type === 'blacklist' && entry.selector === 'url' && entry.value?.startsWith('http')) {
          rows.push({ url: entry.value, label: 2 });
          ruleMalwareCount++;
        }
      }
      if (ruleMalwareCount > 0) {
        malwareCount += ruleMalwareCount;
        console.log(`  Loaded ${ruleMalwareCount} malware URLs from rules.json`);
      }
    } catch (err) {
      console.warn('⚠️ Could not read rules.json malware URLs:', err.message);
    }
  }
  
  // 3. Load safe domains with diverse, realistic enterprise/SaaS URL patterns
  const SAFE_SUBDOMAINS = [
    'app',
    'portal',
    'docs',
    'careers.wd1',
    'hr.wd5',
    'us-east-1.console',
    'eu2.app',
    'api-v2',
    'cdn1',
    'support.na2'
  ];

  let safeCount = 0;
  if (fs.existsSync(TRANCO_CSV_PATH)) {
    console.log('Loading safe domains...');
    const safeText = fs.readFileSync(TRANCO_CSV_PATH, 'utf8');
    const lines = safeText.split('\n');
    let idx = 0;
    for (const line of lines) {
      const domain = line.trim();
      if (domain && !domain.startsWith('#')) {
        const sub = SAFE_SUBDOMAINS[idx % SAFE_SUBDOMAINS.length];
        rows.push({ url: `https://${domain}`, label: 0 });
        rows.push({ url: `https://${domain}/login`, label: 0 });
        rows.push({ url: `https://www.${domain}/index.php?id=${(idx % 900) + 10}`, label: 0 });
        rows.push({ url: `https://${sub}.${domain}/`, label: 0 });
        rows.push({
          url: `https://${sub}.${domain}/en-US/Careers/details/Role_${4000000 + idx}?startDate=a6e09e1f3296100014ae1d5e16f80099&locations=e2d3979e3af101936db42457076cbe8e`,
          label: 0
        });

        idx++;
        safeCount += 5;
        if (safeCount >= 40000) break;
      }
    }
    console.log(`  Loaded ${safeCount} safe URLs`);
  }
  
  if (rows.length === 0) {
    console.error('❌ No dataset rows compiled. Ensure feeds are downloaded first!');
    return;
  }
  
  // 4. Extract features
  console.log(`\nExtracting features for ${rows.length} URLs...`);
  const featureNames = getFeatureNames();
  const csvHeader = [...featureNames, 'label'].join(',');
  const csvLines = [csvHeader];
  
  let processed = 0;
  for (const row of rows) {
    try {
      const features = extractFeatures(row.url);
      const values = featuresToArray(features);
      csvLines.push([...values, row.label].join(','));
    } catch {
      // skip malformed URLs
    }
    if (++processed % 10000 === 0) {
      console.log(`  Processed ${processed}/${rows.length}`);
    }
  }
  
  fs.mkdirSync(path.dirname(OUTPUT_CSV_PATH), { recursive: true });
  fs.writeFileSync(OUTPUT_CSV_PATH, csvLines.join('\n'), 'utf8');
  
  console.log(`\n✓ Dataset saved: ${csvLines.length - 1} samples`);
  console.log(`  File location: ${OUTPUT_CSV_PATH}`);
}

buildDataset().catch(console.error);
