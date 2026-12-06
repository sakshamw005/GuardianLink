const fetch = require('node-fetch');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const CACHE_DIR = path.join(__dirname, '../../data/feeds');
fs.mkdirSync(CACHE_DIR, { recursive: true });

async function downloadFeed(url, filename, options = {}) {
  const { 
    maxRetries = 3, 
    retryDelayMs = 2000,
    timeoutMs = 30000,
    decompress = false
  } = options;

  const filePath = path.join(CACHE_DIR, filename);

  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    try {
      console.log(`[FeedDownloader] Downloading ${filename} (attempt ${attempt})`);
      
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      
      const res = await fetch(url, {
        signal: controller.signal,
        headers: {
          'User-Agent': 'GuardianLink-SecurityScanner/1.0',
          'Accept-Encoding': 'gzip, deflate'
        }
      });
      
      clearTimeout(timer);
      
      if (!res.ok) throw new Error(`HTTP ${res.status}: ${res.statusText}`);
      
      const buffer = await res.buffer();
      
      let data;
      if (decompress || url.endsWith('.gz')) {
        data = zlib.gunzipSync(buffer).toString('utf8');
      } else {
        data = buffer.toString('utf8');
      }
      
      // Write raw cache
      fs.writeFileSync(filePath, data, 'utf8');
      console.log(`[FeedDownloader] ✓ ${filename}: ${data.split('\n').length} lines`);
      
      return data;
      
    } catch (err) {
      console.error(`[FeedDownloader] Attempt ${attempt} failed for ${filename}:`, err.message);
      if (attempt < maxRetries) {
        await new Promise(r => setTimeout(r, retryDelayMs * attempt));
      } else {
        // Try loading from cache
        if (fs.existsSync(filePath)) {
          console.warn(`[FeedDownloader] Using cached version of ${filename}`);
          return fs.readFileSync(filePath, 'utf8');
        }
        throw err;
      }
    }
  }
}

module.exports = { downloadFeed };
