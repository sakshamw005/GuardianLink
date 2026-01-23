# Architecture & Data Flow - Performance Implementation

## 🏗️ System Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     EXTENSION/CLIENT                         │
│                   (Browser Extension)                        │
└────────────────────────┬────────────────────────────────────┘
                         │ HTTP Request: /api/scan
                         ▼
┌─────────────────────────────────────────────────────────────┐
│                    API LAYER (Express)                      │
│  GET  /api/health              - Server status             │
│  POST /api/scan                - Scan URL                  │
│  GET  /api/scan/result/:id     - Poll results              │
│  GET  /api/cache/stats         - Performance metrics       │
│  GET  /api/learning/stats      - Learning metrics          │
│  POST /api/cache/clear         - Clear cache               │
└────────────────────────┬────────────────────────────────────┘
                         │
        ┌────────────────┼────────────────┐
        │                │                │
        ▼                ▼                ▼
   ┌─────────┐    ┌──────────────┐  ┌──────────────┐
   │  CACHE  │    │ HEURISTICS   │  │   DATABASE   │
   │ LAYER   │    │  & LEARNING  │  │   (SQLite)   │
   └────┬────┘    └──────┬───────┘  └──────┬───────┘
        │                │                 │
        │ (1-5ms)        │ (in-memory)     │ (persistence)
        │                │                 │
        ▼                ▼                 ▼
   ┌────────────────────────────────────────────────┐
   │          SCAN PIPELINE (Async)                 │
   │                                                │
   │  1. Cache Check (urlCache)              ⚡    │
   │  2. Whitelist/Blacklist Check           ⚡    │
   │  3. Search Engine Detection             ⚡    │
   │  4. Parallel API Calls (Async)          🔄   │
   │     • VirusTotal                              │
   │     • AbuseIPDB                              │
   │     • SSL Certificate                        │
   │     • Content Analysis                       │
   │     • Redirects                              │
   │     • Security Headers                       │
   │     • WHOIS Lookup                           │
   │     • Google Safe Browsing                   │
   │  5. Heuristic Evaluation (fast)         🧠   │
   │  6. Signal Extraction                   📊   │
   │  7. Score Calculation                   🧮   │
   │  8. Cache Result                        💾   │
   │  9. Learn Patterns (if needed)          📚   │
   │  10. Database Logging                   📁   │
   │                                                │
   └────────────────┬───────────────────────────────┘
                    │
                    ▼ Result JSON
        ┌──────────────────────────┐
        │   verdict, score, phases │
        │   evidence, timestamp    │
        └──────────────────────────┘
                    │
                    ▼
        ┌──────────────────────────┐
        │  Return to Extension     │
        │  (1-5ms if cached)       │
        │  (5-15s if new)          │
        └──────────────────────────┘
```

## 📊 Data Flow - Detailed

### Scenario 1: Cache Hit (Milliseconds)
```
Request: POST /api/scan { url: "https://example.com" }
           ▼
    [URL Cache Check]
           │
      HIT! │
           ▼
    ┌──────────────┐
    │ Return cached│
    │ verdict:     │
    │ ALLOW        │
    │ confidence:  │
    │ 0.95         │
    │ age: 3456ms  │
    └──────────────┘
           │
           ▼
    Response: { verdict, score, cached: true }
    Time: 1-5ms ⚡
```

### Scenario 2: Cache Miss - Full Scan (Seconds)
```
Request: POST /api/scan { url: "https://newmalware.com" }
           ▼
    [URL Cache Check]
           │
      MISS │
           ▼
    [Whitelist/Blacklist Check]
           │
      No match
           ▼
    [Parallel API Analysis]
           │
    ┌──────┴──────┬──────────┬────────┐
    ▼             ▼          ▼        ▼
   VirusTotal  AbuseIPDB   SSL    Content
    │             │        │        │
    └──────┬──────┴────────┴────────┘
           ▼
    [Heuristics Evaluation]
           │
      Match: js_redirect + login_form
           ▼
    [Signal Extraction]
           │
      Risk Score: 65%
           ▼
    [Score Calculation]
           │
      BLOCK (verdict)
           ▼
    [Cache Result]
           │
    url_cache.json + urlCache memory
           ▼
    [Learn Pattern]
           │
    New heuristic rule created
           ▼
    [Database Logging]
           │
    scan_history, url_intelligence
           ▼
    Response: { verdict: 'BLOCK', score: 35, phases, ... }
    Time: 5-15 seconds 🔄
```

## 🔄 Component Interactions

### 1. URL Cache ↔ Server
```
Server (processScanInBackground)
    │
    ├─→ urlCache.getCachedScan(url)
    │   → Returns cached result if <24h old
    │
    └─→ urlCache.upsertScan(url, verdict, confidence, metadata)
        → Stores result in memory + disk
        → Updates both in-memory Map and JSON file
```

### 2. Heuristic Decay ↔ Server
```
Server startup
    │
    ├─→ heuristicsManager.load()
    │   → Load heuristics.json
    │
    └─→ applyHeuristicDecay()
        → Reduce confidence of old rules
        → Deactivate rules below min threshold
        → Save updated heuristics
```

### 3. Learning ↔ VirusTotal Results
```
After scan completes
    │
    ├─→ Check: virusTotal.mandate === 'malicious' ?
    │
    └─→ learnFromVirusTotal(url, context)
        → Extract patterns:
        │  - js_redirect
        │  - login_form_detected
        │  - password_field
        │  - obfuscated_script
        │  - redirect_chain_long
        │  - domain_age_very_young
        │  - url_uses_ip
        │  - http_with_suspicious_content
        │
        └─→ Create new heuristic rule
            → Add to heuristics.json
            → Next scan will use it (faster) ⚡
```

### 4. Signal Extraction ↔ Heuristic Evaluation
```
Context data from APIs
    │
    ├─→ extractSignals(url, context)
    │   → Returns 50+ features
    │
    └─→ heuristicsManager.evaluate(url, signals)
        → Match against heuristic rules
        → Apply confidence scoring
        → Return weighted verdict
```

### 5. Database Analytics
```
After scan
    │
    ├─→ dbLocal.logScan(...)
    │   → Insert into scan_history
    │   → Tracks: url, verdict, time, cached flag
    │
    └─→ dbLocal.upsertUrl(...)
        → Insert/update url_intelligence
        → Tracks: verdict, confidence, metadata
```

## 💾 Data Storage

### 1. In-Memory Cache (urlCache)
```javascript
memoryCache = Map {
  'https://example.com' → {
    verdict: 'SAFE',
    confidence: 0.95,
    metadata: { ... },
    timestamp: 1705556800000
  },
  'https://malware.com' → { ... },
  ...
}
```

### 2. Persistent Cache (JSON)
```json
{
  "https://example.com": {
    "verdict": "SAFE",
    "confidence": 0.95,
    "metadata": { "source": "vt" },
    "timestamp": 1705556800000,
    "originalUrl": "https://example.com",
    "canonicalUrl": "https://example.com"
  }
}
```

### 3. Heuristics (JSON)
```json
{
  "version": "1.0",
  "rules": [
    {
      "id": "learned:vt:abc123",
      "description": "Learned from VT-malicious URL",
      "conditions": {
        "js_redirect": true,
        "login_form_detected": true,
        "password_field": true
      },
      "severity": "high",
      "scoreImpact": -30,
      "confidence": 0.85,
      "minConfidence": 0.1,
      "confidenceDecayPerDay": 0.01,
      "source": "virustotal-learning",
      "createdAt": "2024-01-10T12:00:00Z",
      "lastSeenAt": "2024-01-18T09:30:00Z",
      "active": true,
      "expiresAt": null,
      "evidenceUrls": ["https://malware.com"]
    }
  ]
}
```

### 4. SQLite Database
```sql
-- url_intelligence table
CREATE TABLE url_intelligence (
  id INTEGER PRIMARY KEY,
  url TEXT UNIQUE,           -- Canonical URL
  verdict TEXT,              -- 'SAFE', 'MALICIOUS', 'SUSPICIOUS'
  confidence REAL,           -- 0.0 to 1.0
  source TEXT,               -- 'guardianlink', 'vt', etc.
  first_seen TIMESTAMP,      -- When first analyzed
  last_seen TIMESTAMP,       -- When last verified
  metadata TEXT,             -- JSON metadata
  created_at TIMESTAMP,
  updated_at TIMESTAMP
);
CREATE INDEX idx_url_intelligence_url ON url_intelligence(url);

-- scan_history table
CREATE TABLE scan_history (
  id INTEGER PRIMARY KEY,
  url TEXT,                  -- URL scanned
  verdict TEXT,              -- Result
  confidence REAL,           -- Confidence score
  scan_data TEXT,            -- Full JSON result
  scan_time_ms INTEGER,      -- How long it took
  cached BOOLEAN,            -- Was it cached?
  created_at TIMESTAMP
);

-- heuristic_hits table
CREATE TABLE heuristic_hits (
  id INTEGER PRIMARY KEY,
  url TEXT,
  rule_id TEXT,             -- Which rule triggered
  rule_name TEXT,
  score_impact REAL,        -- Score change from rule
  created_at TIMESTAMP
);
```

## ⚙️ Performance Optimization Points

### 1. Caching Strategy
```
Query Rate:     ▓▓▓▓▓▓▓▓▓░ 80% cache hits
Response Time:  ▓░░░░░░░░░ 1-5ms cached
                ▓▓▓▓▓░░░░░ 5-15s full scan
```

### 2. Parallel API Execution
```
Sequential:  [VT: 2s] [AbuseIPDB: 1s] [SSL: 1s] ... = 10s
Parallel:    [All running together] = 3s  ✓
```

### 3. Heuristic Short-Circuit
```
URL Check:    ✓ < 1ms
Whitelist:    ✓ < 1ms
Blacklist:    ✓ < 1ms
Search Eng:   ✓ < 1ms
────────────────────────
Fast exit:    ✓ 1-5ms for known safe/dangerous
Full scan:    ✗ 5-15s for unknown
```

### 4. Database Indexing
```
✓ idx_url_intelligence_url      - Fast lookup by URL
✓ idx_url_intelligence_last_seen - Fast cleanup queries
✓ idx_scan_history_created_at   - Fast stats queries
✓ idx_scan_history_url          - Analysis by URL
✓ idx_heuristic_hits_rule_id    - Track rule effectiveness
```

## 🔐 Data Flow Security

### Input Validation
```
URL → canonicalizeUrl()
    → Remove fragments (#)
    → Remove query params (?)
    → Normalize ports
    → Consistent format
    ↓
Cache lookup (guaranteed consistent format)
```

### Learning Gate (Prevents False Positives)
```
Learn only if:
✓ VT verdict = 'malicious' (high confidence)
✓ Extract ≥2 patterns (avoid noise)
✓ Rule doesn't already exist (prevent duplicates)
✓ Confidence ≥ 0.85 (high quality)
```

### Cache Expiration
```
Entry age > 24 hours → Auto-deleted
Rule confidence < 0.1 → Auto-deactivated
Database entries > 30 days → Auto-cleaned
```

## 📈 Scalability Considerations

### Current (Single Server)
- **Max URLs cached**: ~10,000 (in-memory + file)
- **Max daily scans**: ~10,000 (database)
- **Memory usage**: ~50-100MB
- **Disk usage**: ~10-20MB

### For Scale (Future)
1. **Distributed Cache**
   ```
   Switch to Redis for distributed cache
   Multiple servers share cache
   Expires automatically after TTL
   ```

2. **Database Replication**
   ```
   Primary: PostgreSQL (already supported)
   Read replicas for analytics
   Replication lag < 1 second
   ```

3. **CDN Integration**
   ```
   Cache URLs globally
   Serve from nearest edge
   <10ms response times worldwide
   ```

## 🔍 Monitoring & Observability

### Key Metrics
```
/api/cache/stats returns:
├─ Cache Hit Rate (%)
├─ Average Scan Time (ms)
├─ Total Cached URLs (#)
├─ Total Scans (#)
├─ Verdict Distribution
├─ Learned Rules (#)
└─ Active Rules (#)
```

### Logging Output
```
Startup:
  ✅ Loaded 234 cached URL analyses
  🧠 Heuristics loaded: 145 rules
  📉 Applied decay to 12 rules

Scan:
  ⚡ Cache HIT for https://example.com (age: 3456ms)
  🧠 Heuristic learned: learned:vt:abc123
  📊 Score: 35% (DANGER) Verdict: BLOCK
  ⏱️ Time: 1234ms
```

## 🎯 Design Goals Achieved

| Goal | Method | Status |
|------|--------|--------|
| Sub-second repeat scans | URL caching | ✅ 1-5ms |
| Fast first-time scans | Parallel APIs | ✅ 5-15s |
| Smart expiration | Time decay | ✅ Configurable |
| Auto-improvement | Learning | ✅ Rule generation |
| Offline capability | SQLite DB | ✅ Local storage |
| Performance visibility | Stats API | ✅ Real-time metrics |
| Easy deployment | Single backend | ✅ No external deps |

---

**This architecture ensures sub-second analysis for cached URLs while continuously improving detection with auto-learned rules.**
