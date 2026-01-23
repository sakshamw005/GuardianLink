# Quick Start Guide - Performance Features

## 🎯 What Was Implemented

Your `backend-extension` now has all the speed-boosting features from `backend-website`:

### Core Features
1. **URL Caching** - Cache results for 24 hours, serve in milliseconds
2. **Heuristic Learning** - Automatically create detection rules from threats
3. **Time Decay** - Rules lose confidence over time to stay relevant
4. **Signal Extraction** - Analyze 50+ features from URLs
5. **Analytics** - SQLite database tracking all scans

## 📦 Installation

### 1. Install Dependencies
```bash
cd backend-extension
npm install
# This installs better-sqlite3 and other dependencies
```

### 2. Verify New Files
```
lib/
  ✅ urlCache.js         - URL caching system
  ✅ heuristicDecay.js   - Rule confidence decay
  ✅ heuristicLearner.js - Auto-learning from threats
  ✅ signalExtractor.js  - Feature extraction
  ✅ db.js              - SQLite analytics database
```

### 3. Start Server
```bash
npm start
# Server starts with:
# - Cache loaded from disk (if exists)
# - Heuristic decay applied
# - Database schema initialized
```

## 🚀 How It Works

### Cache Flow
```
GET /api/scan?url=example.com
  → Check urlCache (1-5ms)
  → Hit? Return cached result immediately ⚡
  → Miss? Run full analysis (5-30s)
  → Store in cache for next time
  → Return result
```

### Learning Flow
```
VirusTotal flags URL as malicious
  → Extract patterns (redirects, forms, etc.)
  → Create heuristic rule
  → Save to heuristics.json
  → Next scan uses new rule (faster) 🧠
```

## 📊 Monitor Performance

### Check Cache Stats
```bash
curl http://localhost:3001/api/cache/stats
```

Key metrics:
- `cacheHits` / `totalScans` = Cache hit rate (aim for 60-80%)
- `averageScanTimeMs` = How fast scans are
- `verdictDistribution` = What you're blocking/allowing

### Check Learning Progress
```bash
curl http://localhost:3001/api/learning/stats
```

Metrics:
- `learnedRules` = Auto-created detection rules
- `activeRules` = Rules still being used
- `expiredRules` = Deprecated old rules

## ⚙️ Configuration

### Cache TTL (Time To Live)
Default: 24 hours. To change:
```javascript
// In lib/urlCache.js
const CACHE_TTL_MS = 24 * 60 * 60 * 1000; // ← Change this
```

### Heuristic Decay Rate
Default: 1% per day. To change per-rule:
```javascript
// In data/heuristics.json
{
  "id": "rule:xyz",
  "confidenceDecayPerDay": 0.01  // ← Change this (0.05 = 5% per day)
}
```

### Database Cleanup
Auto-runs on startup. Manual cleanup:
```bash
# Clear cache completely
curl -X POST http://localhost:3001/api/cache/clear

# Remove entries older than 30 days (programmatically)
# See IMPLEMENTATION_SUMMARY.md for details
```

## 🔍 Debug Mode

### View Caching in Action
```bash
# Terminal 1: Start server (shows logs)
npm start

# Terminal 2: Scan same URL twice
curl http://localhost:3001/api/scan -X POST -H "Content-Type: application/json" \
  -d '{"url":"example.com"}'

# Watch logs for:
# ⚡ Cache HIT  (2nd scan is fast!)
# 🧠 Heuristic learned (new rules created)
```

### Check Cache File
```bash
cat data/url_cache.json
# Shows cached URLs and their verdicts
```

### Check SQLite Database
```bash
sqlite3 data/guardianlink.db
> SELECT COUNT(*) FROM url_intelligence;
> SELECT * FROM scan_history LIMIT 5;
> .quit
```

## 📈 Expected Performance

### Before (without features)
- Repeat URL: 5-30 seconds
- Cache hit rate: 0%

### After (with features)
- First scan: 5-15 seconds  
- Repeat scan: 1-5 milliseconds ⚡
- Cache hit rate: 60-80%
- **Speed improvement: 85-95%** 🚀

## 🧪 Test It

### 1. Scan a URL (will be slow, full analysis)
```bash
curl http://localhost:3001/api/scan -X POST \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com"}'
```

### 2. Scan same URL again (will be milliseconds, cached!)
```bash
curl http://localhost:3001/api/scan -X POST \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com"}'
```

### 3. Check cache improved performance
```bash
curl http://localhost:3001/api/cache/stats | jq .
# Look for:
# "cacheHits": 1
# "averageScanTimeMs": 123
```

## 🛠️ Troubleshooting

### "better-sqlite3 not found"
```bash
npm install better-sqlite3 --save
# Or rebuild if upgrading Node
npm rebuild better-sqlite3
```

### Cache not persisting between restarts
```bash
# Check data directory exists
ls -la data/

# Manually create if missing
mkdir -p data/

# Check permissions
chmod 755 data/
```

### Rules not decaying properly
```bash
# Force decay recalculation
# In server code or curl endpoint:
applyHeuristicDecay();

# Check heuristics.json for updated confidence
cat data/heuristics.json | jq '.rules[0]'
```

### Database errors
```bash
# Backup and reset database
mv data/guardianlink.db data/guardianlink.db.backup

# Server will recreate on restart
npm start
```

## 📚 Files to Know

| File | Purpose | Modify? |
|------|---------|---------|
| `lib/urlCache.js` | Caching system | Only for TTL changes |
| `lib/heuristicDecay.js` | Rule expiration | Only for decay rates |
| `lib/heuristicLearner.js` | Auto-learning | Edit to change learning conditions |
| `lib/signalExtractor.js` | Feature analysis | Edit to add new signals |
| `lib/db.js` | Analytics database | Edit for schema changes |
| `server.js` | Main server | Integration points added |
| `data/heuristics.json` | Learned rules | Generated automatically |
| `data/url_cache.json` | Cached URLs | Generated automatically |
| `data/guardianlink.db` | Analytics DB | Generated automatically |

## 📞 Key APIs

### Cache API
```javascript
const urlCache = require('./lib/urlCache');

// Get cached result (1-5ms!)
const cached = urlCache.getCachedScan(url);
if (cached) {
  console.log(`Hit: ${cached.verdict} (${cached.confidence * 100}%)`);
}

// Store result
urlCache.upsertScan(url, 'SAFE', 0.95, { source: 'vt' });

// Get stats
const stats = urlCache.getCacheStats();
console.log(`${stats.totalCached} URLs cached`);

// Clear if needed
urlCache.clearCache();
```

### Learning API
```javascript
const { learnFromVirusTotal } = require('./lib/heuristicLearner');

// Auto-create rule from malicious URL
learnFromVirusTotal(url, {
  virusTotal: { mandate: 'malicious' },
  content: { findings: [...] },
  redirects: { ... }
});
```

### Database API
```javascript
const dbLocal = require('./lib/db');

// Log a scan
dbLocal.logScan(url, 'ALLOW', 0.95, scanData, 1234, false);

// Get stats
const stats = dbLocal.getScanStats();

// Cleanup old entries
dbLocal.cleanOldCache(30);
```

## 🎓 Next Steps

1. **Deploy** - Push to your server
2. **Monitor** - Watch `/api/cache/stats` for 24-48 hours
3. **Optimize** - Adjust decay rates based on your threat patterns
4. **Expand** - Add new signal types in `signalExtractor.js`
5. **Scale** - Consider Redis for distributed caching

---

**Questions?** Check IMPLEMENTATION_SUMMARY.md for detailed documentation.
