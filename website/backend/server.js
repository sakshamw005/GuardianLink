const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '.env') });
const express = require('express');
const cors = require('cors');
const fetch = require('node-fetch');
const rulesManager = require('./lib/rulesManager');
const crypto = require('crypto');
const scansStore = new Map(); // scanId -> { id, userId, url, status, scan_result, created_at }
const extensionSessions = new Map(); // extensionToken -> { sessionId, deviceInfo, createdAt }
const heuristicsManager = require('./lib/heuristicsManager');
const { learnFromVirusTotal } = require('./lib/heuristicLearner');
const app = express();
const PORT = process.env.PORT || 3001;
const { applyHeuristicDecay } = require('./lib/heuristicDecay');
const { getCachedScan, upsertScan , canonicalizeUrl } = require('./lib/urlCache');

// Layered Security Imports
const feedManager = require('./lib/feeds/feedManager');
const { checkFeedIntelligence } = require('./lib/intelligence/feedLookup');
const { rdapLookup } = require('./lib/rdap/rdapLookup');
const { classifyUrl, loadModel, isModelAvailable } = require('./lib/ml/mlEvaluator');
const { analyzeContent } = require('./lib/contentAnalyzer');
const { extractApexDomain } = require('./lib/domainUtils');
const { checkLocalOrPrivateTarget, preflightResolve } = require('./lib/preflight');

const DEFAULT_REQUEST_TIMEOUT_MS = 3000;

async function fetchWithTimeout(resource, options = {}, timeoutMs = DEFAULT_REQUEST_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(resource, {
      ...options,
      signal: controller.signal
    });
    return { response, cleanup: () => clearTimeout(timer) };
  } catch (err) {
    clearTimeout(timer);
    throw err;
  }
}

async function dnsLookupWithTimeout(hostname, timeoutMs = 2000) {
  const dns = require('dns').promises;
  let timer;
  try {
    return await Promise.race([
      dns.lookup(hostname),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('DNS lookup timeout')), timeoutMs);
      })
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function checkURLReachability(inputUrl) {
  return preflightResolve(inputUrl, { timeoutMs: 5000 });
}


// ========== MIDDLEWARE ==========
const allowedOrigins = [
  "http://localhost:3000",
  "http://localhost:3001",
  "http://localhost:5173",
  "http://localhost:5174",
  "http://127.0.0.1:3000",
  "http://127.0.0.1:3001",
  "http://127.0.0.1:5173",
  "http://127.0.0.1:5174",
  "https://guardianlink-backend-q2cy.onrender.com"
];

app.use(cors({
  origin: (origin, callback) => {
    if (!origin) {
      return callback(null, true);
    }

    if (process.env.NODE_ENV === 'production') {
      return callback(null, true);
    }

    const allowedOrigins = [
      "http://localhost:3000",
      "http://localhost:3001",
      "http://localhost:5173",
      "http://localhost:5174",
      "http://127.0.0.1:3000",
      "http://127.0.0.1:5173"
    ];

    if (allowedOrigins.includes(origin)) {
      return callback(null, true);
    }

    return callback(null, false);
  },
  credentials: true
}));
// Capture raw body while validating initial JSON character to avoid consuming the stream twice
app.use(express.json({
  verify: (req, res, buf) => {
    try { req.rawBody = buf.toString(); } catch (e) { req.rawBody = null; }
    const trimmed = (req.rawBody || '').trimLeft();
    if (trimmed && !trimmed.startsWith('{') && !trimmed.startsWith('[')) {
      const err = new Error('Request body is not valid JSON (unexpected leading character)');
      err.type = 'entity.parse.failed';
      throw err;
    }
  }
}));

// Better JSON parse error responses (body-parser errors are surfaced here)
app.use((err, req, res, next) => {
  if (err && err.type === 'entity.parse.failed') {
    console.warn('Invalid JSON body received:', err.message);
    // Log raw body for debugging (avoid logging sensitive data in production)
    console.warn('Raw body preview:', (req && req.rawBody) ? req.rawBody.slice(0, 1000) : '<<none>>');
    return res.status(400).json({
      error: 'INVALID_JSON',
      message: 'Request body is not valid JSON',
      details: err.message
    });
  }
  next(err);
});
// Load rules (whitelist / blacklist) into memory
try {
  rulesManager.load();
  console.log(`Rules loaded: ${rulesManager.count()} entries`);
} catch (err) {
  console.error('Failed to load rules:', err);
}

// Load heuristic rules
try {
  heuristicsManager.load();
  applyHeuristicDecay();
  console.log(`Heuristics loaded: ${heuristicsManager.getAll().rules.length} rules`);
} catch (err) {
  console.error('Failed to load heuristics:', err);
}

// Rate limiting middleware
const rateLimit = require('express-rate-limit');
const limiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: process.env.RATE_LIMIT || 100,
  message: 'Too many requests'
});
app.use('/api/', limiter);

// Extension token verification (in-memory)
function verifyExtensionToken(req, res, next) {
  const token = req.headers['x-extension-token'];
  if (!token) return res.status(401).json({ error: 'No extension token' });
  const session = extensionSessions.get(token);
  if (!session) return res.status(401).json({ error: 'Invalid extension token' });
  req.session = session;
  next();
}
// ========== SCANNING ENDPOINTS ==========

// VirusTotal URL scan
async function scanWithVirusTotal(url, options = {}) {
  const apiKey = options.apiKey ?? process.env.VIRUSTOTAL_API_KEY;
  const fetchImpl = options.fetchImpl || null;
  
  if (!apiKey) {
    console.warn('⚠️ VirusTotal API key not configured');
    return {
      error: 'API key not configured',
      score: 0,
      maxScore: 25,
      status: 'skipped',
      available: false,
      findings: ['ℹ VirusTotal API key not configured — excluded from total score calculation']
    };
  }
  
  const deadline = Date.now() + DEFAULT_REQUEST_TIMEOUT_MS;

  try {
    const normalizedVtUrl = url.startsWith('http') ? url : `https://${url}`;
    const urlId = Buffer.from(normalizedVtUrl).toString('base64url');

    const doFetchJson = async (targetUrl, fetchOpts, timeoutMs) => {
      if (fetchImpl) {
        const res = await fetchImpl(targetUrl, fetchOpts);
        const data = await res.json().catch(() => null);
        return { res, data };
      }
      const { response: res, cleanup } = await fetchWithTimeout(targetUrl, fetchOpts, timeoutMs);
      try {
        const data = await res.json().catch(() => null);
        return { res, data };
      } finally {
        cleanup();
      }
    };

    // Fast path: check existing VirusTotal URL report in a single GET
    let attributes = null;
    let domainFallbackUsed = false;
    const apexDomain = extractApexDomain(normalizedVtUrl).apexDomain;

    const { res: reportRes, data: reportData } = await doFetchJson(
      `https://www.virustotal.com/api/v3/urls/${urlId}`,
      { headers: { 'x-apikey': apiKey } },
      DEFAULT_REQUEST_TIMEOUT_MS
    );

    if (reportData?.error && reportRes.status !== 404) {
      const errorMsg = reportData.error.message || JSON.stringify(reportData.error);
      if (errorMsg.includes('API key') || errorMsg.includes('Invalid') || errorMsg.includes('Unauthorized')) {
        console.error('❌ VirusTotal API key error:', errorMsg);
        return {
          error: 'Invalid or expired API key',
          score: 0,
          maxScore: 25,
          status: 'skipped',
          available: false,
          findings: ['ℹ VirusTotal API key invalid or expired — excluded from total score calculation']
        };
      }
      return {
        error: errorMsg,
        score: 0,
        maxScore: 25,
        status: 'skipped',
        available: false,
        findings: [`ℹ VirusTotal lookup unavailable (${errorMsg}) — excluded from total score`]
      };
    }

    if (reportRes.ok && reportData?.data?.attributes?.last_analysis_stats) {
      attributes = reportData.data.attributes;
    } else if (apexDomain) {
      // Unindexed parameterized URL (404): fall back immediately to domain reputation
      // Fire-and-forget URL submission so VirusTotal indexes this URL asynchronously
      if (!fetchImpl) {
        fetchWithTimeout(
          'https://www.virustotal.com/api/v3/urls',
          {
            method: 'POST',
            headers: {
              'x-apikey': apiKey,
              'Content-Type': 'application/x-www-form-urlencoded'
            },
            body: `url=${encodeURIComponent(normalizedVtUrl)}`
          },
          2000
        )
          .then(({ cleanup }) => cleanup())
          .catch(() => {});
      }

      const remaining = Math.max(800, deadline - Date.now());
      const { res: domRes, data: domData } = await doFetchJson(
        `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(apexDomain)}`,
        { headers: { 'x-apikey': apiKey } },
        remaining
      );
      if (domRes.ok && domData?.data?.attributes?.last_analysis_stats) {
        attributes = domData.data.attributes;
        domainFallbackUsed = true;
      }
    }

    if (!attributes) {
      return {
        error: 'VirusTotal report unavailable',
        score: 0,
        maxScore: 25,
        status: 'skipped',
        available: false,
        findings: ['ℹ VirusTotal URL & domain report unavailable — excluded from total score calculation']
      };
    }

    const stats = attributes.last_analysis_stats || attributes.stats || {};
    const results = attributes.last_analysis_results || attributes.results || {};
    const MALWARE_KEYWORDS = [
      'trojan',
      'malware',
      'downloader',
      'phishing',
      'backdoor',
      'dropper',
      'worm',
      'ransom'
    ];

    const maliciousFindings = Object.entries(results)
      .filter(([_, engine]) => {
        // Explicit malicious / suspicious
        if (engine.category === 'malicious' || engine.category === 'suspicious') {
          return true;
        }

        // Fallback: keyword-based detection in result
        if (engine.result) {
          const r = engine.result.toLowerCase();
          return MALWARE_KEYWORDS.some(k => r.includes(k));
        }

        return false;
      })
      .map(([vendor, engine]) => ({
        vendor,
        category: engine.category,
        result: engine.result || 'Detected'
      }));

    const malicious = stats.malicious || 0;
    const suspicious = stats.suspicious || 0;
    const harmless = stats.harmless || 0;
    const undetected = stats.undetected || 0;
    const total = malicious + suspicious + harmless + undetected;
    const totalLabel = total > 0 ? String(total) : '90+';

    const maliciousVendors = maliciousFindings.filter(
      f => f.category === 'malicious' || MALWARE_KEYWORDS.some(k => (f.result || '').toLowerCase().includes(k))
    );
    const maliciousCount = Math.max(malicious, maliciousVendors.length);

    /* =========================
      TIERED VIRUSTOTAL SCORING
      ========================= */
    const targetDesc = domainFallbackUsed ? `domain ${apexDomain} (unindexed URL path)` : 'this URL';

    if (maliciousCount === 1) {
      return {
        malicious: maliciousCount,
        suspicious,
        harmless,
        undetected,
        total,
        domainFallback: domainFallbackUsed,
        score: 18,
        maxScore: 25,
        status: 'warning',
        findings: [
          `⚠ Flagged by 1/${totalLabel} vendors for ${targetDesc} on VirusTotal — likely isolated false positive (-7 pts)`,
          ...maliciousVendors
        ],
        deductions: [
          {
            reason: 'Single-vendor VirusTotal detection (likely isolated false positive)',
            penalty: 7
          }
        ]
      };
    }

    if (maliciousCount >= 2 && maliciousCount <= 3) {
      return {
        malicious: maliciousCount,
        suspicious,
        harmless,
        undetected,
        total,
        score: 8,
        maxScore: 25,
        status: 'danger',
        findings: [
          `✗ Flagged by ${maliciousCount}/${totalLabel} security vendors on VirusTotal (-17 pts)`,
          ...maliciousVendors
        ],
        deductions: [
          {
            reason: `${maliciousCount} security vendors flagged this URL as malicious`,
            penalty: 17
          }
        ]
      };
    }

    if (maliciousCount >= 4) {
      return {
        malicious: maliciousCount,
        suspicious,
        harmless,
        undetected,
        total,
        score: 0,
        maxScore: 25,
        status: 'danger',
        mandate: 'malicious',
        findings: [
          `✗ Flagged by ${maliciousCount}/${totalLabel} security vendors on VirusTotal — high-risk threat (-25 pts)`,
          ...maliciousVendors
        ],
        deductions: [
          {
            reason: `${maliciousCount} security vendors flagged this URL as malicious`,
            penalty: 25
          }
        ]
      };
    }

    // Suspicious only (0 malicious)
    if (suspicious > 0) {
      const score = Math.max(15, 25 - suspicious * 2);
      const deducted = 25 - score;
      return {
        malicious: 0,
        suspicious,
        harmless,
        undetected,
        total,
        score,
        maxScore: 25,
        status: 'warning',
        findings: [
          `⚠ ${suspicious}/${totalLabel} security vendors marked this URL suspicious (-${deducted} pts)`
        ]
      };
    }

    // Clean
    return {
      malicious,
      suspicious,
      harmless,
      undetected,
      total,

      score: 25,
      maxScore: 25,
      status: 'safe',
      domainFallback: domainFallbackUsed,
      findings: [
        `✓ 0/${totalLabel} vendors flagged ${targetDesc}`,
        `✓ ${harmless} vendors confirmed ${domainFallbackUsed ? 'domain' : 'URL'} harmless`
      ]
    };
  } catch (error) {
    console.error('VirusTotal error:', error);
    return {
      error: error.message,
      score: 0,
      maxScore: 25,
      status: 'skipped',
      available: false,
      findings: [`ℹ VirusTotal scan error (${error.message}) — excluded from total score`]
    };
  }
    }

// AbuseIPDB check (for domain IP)
async function checkWithAbuseIPDB(domain) {
  const apiKey = process.env.ABUSEIPDB_API_KEY;
  
  if (!apiKey) {
    console.warn('⚠️ AbuseIPDB API key not configured');
    return {
      error: 'API key not configured',
      score: 0,
      maxScore: 15,
      status: 'skipped',
      available: false,
      findings: ['ℹ AbuseIPDB API key not configured — excluded from total score calculation']
    };
  }
  
  try {
    let ip;
    try {
      const hostname = new URL(domain.startsWith('http') ? domain : `https://${domain}`).hostname;
      const addresses = await dnsLookupWithTimeout(hostname, 2000);
      ip = addresses.address;
    } catch (dnsError) {
      console.error('DNS lookup error:', dnsError);
      return {
        error: 'Could not resolve domain',
        score: 0,
        maxScore: 15,
        status: 'skipped',
        findings: ['ℹ Could not resolve domain IP for AbuseIPDB lookup — excluded from total score']
      };
    }

    const { response, cleanup } = await fetchWithTimeout(
      `https://api.abuseipdb.com/api/v2/check?ipAddress=${ip}&maxAgeInDays=90`,
      {
        headers: {
          'Key': apiKey,
          'Accept': 'application/json'
        }
      },
      DEFAULT_REQUEST_TIMEOUT_MS
    );
    let data;
    try {
      data = await response.json();
    } finally {
      cleanup();
    }
    
    if (data.errors) {
      const errorMsg = data.errors[0]?.detail || JSON.stringify(data.errors);
      if (errorMsg.includes('API key') || errorMsg.includes('Invalid') || errorMsg.includes('Unauthorized')) {
        console.error('❌ AbuseIPDB API key error:', errorMsg);
        return {
          error: 'Invalid or expired API key',
          score: 0,
          maxScore: 15,
          status: 'skipped',
          available: false,
          findings: ['ℹ AbuseIPDB API key invalid or expired — excluded from total score calculation']
        };
      }
      console.error('AbuseIPDB error:', data.errors);
      return {
        error: errorMsg,
        score: 0,
        maxScore: 15,
        status: 'skipped',
        findings: [`ℹ AbuseIPDB lookup unavailable (${errorMsg}) — excluded from total score`]
      };
    }
    
    const abuseScore = data.data?.abuseConfidenceScore || 0;
    const totalReports = data.data?.totalReports || 0;
    
    // Calculate our score (higher is better, so invert abuse score)
    const score = Math.round(15 * (1 - abuseScore / 100));
    const deducted = 15 - score;
    const findings = [];

    if (deducted === 0) {
      findings.push(`✓ IP ${ip} has ${abuseScore}% abuse confidence (${totalReports} reports)`);
      if (data.data?.isp) {
        findings.push(`✓ Hosted by ${data.data.isp}`);
      }
    } else {
      const prefix = abuseScore > 50 ? '✗' : '⚠';
      findings.push(`${prefix} IP ${ip} abuse confidence score: ${abuseScore}% across ${totalReports} reports (-${deducted} pts)`);
    }
    
    return {
      ip,
      abuseConfidenceScore: abuseScore,
      totalReports,
      countryCode: data.data?.countryCode,
      isp: data.data?.isp,
      score,
      maxScore: 15,
      status: abuseScore > 50 ? 'danger' : abuseScore > 20 ? 'warning' : 'safe',
      findings
    };
  } catch (error) {
    console.error('AbuseIPDB error:', error);
    return {
      error: error.message,
      score: 0,
      maxScore: 15,
      status: 'skipped',
      findings: [`ℹ AbuseIPDB lookup failed (${error.message}) — excluded from total score`]
    };
  }
}

// SSL Certificate check
async function checkSSL(url) {
  try {
    const tls = require('tls');
    const urlObj = new URL(url.startsWith('http') ? url : `https://${url}`);

    if (urlObj.protocol !== 'https:') {
      return {
        valid: false,
        error: 'Not using HTTPS',
        score: 0,
        maxScore: 15,
        status: 'danger',
        findings: ['✗ URL does not use HTTPS encryption (-15 pts)']
      };
    }

    return new Promise((resolve) => {
      let settled = false;
      const done = (payload) => {
        if (settled) return;
        settled = true;
        resolve(payload);
      };

      const socket = tls.connect(
        {
          host: urlObj.hostname,
          servername: urlObj.hostname,
          port: Number(urlObj.port) || 443,
          rejectUnauthorized: true
        },
        () => {
          const cert = socket.getPeerCertificate(true);
          const tlsProtocol = typeof socket.getProtocol === 'function' ? socket.getProtocol() : null;
          socket.end();

          if (!cert || Object.keys(cert).length === 0) {
            return done({
              valid: false,
              error: 'No certificate found',
              score: 0,
              maxScore: 15,
              status: 'danger',
              findings: ['✗ No TLS/SSL certificate presented by server (-15 pts)']
            });
          }

          const validFrom = new Date(cert.valid_from);
          const validTo = new Date(cert.valid_to);
          const now = new Date();

          const isValid = now >= validFrom && now <= validTo;
          const daysUntilExpiry = Math.floor(
            (validTo - now) / (1000 * 60 * 60 * 24)
          );
          const issuer = cert.issuer?.O || cert.issuer?.CN || 'Unknown';

          let score = 15;
          let status = 'safe';
          const deductions = [];
          const findings = [];

          if (!isValid) {
            deductions.push({
              reason: 'Invalid or expired SSL certificate',
              penalty: 15
            });
            score = 0;
            status = 'danger';
            findings.push(`✗ Invalid or expired SSL certificate (expired/invalid: ${cert.valid_to}) (-15 pts)`);
          } else if (daysUntilExpiry < 30) {
            deductions.push({
              reason: 'SSL certificate expires soon',
              penalty: 5
            });
            score = 10;
            status = 'warning';
            findings.push(`✓ Valid ${tlsProtocol ? tlsProtocol + ' ' : ''}certificate issued by ${issuer}`);
            findings.push(`⚠ SSL certificate expires in ${daysUntilExpiry} days (-5 pts)`);
          } else {
            findings.push(`✓ Valid ${tlsProtocol ? tlsProtocol + ' ' : ''}HTTPS certificate issued by ${issuer}`);
            findings.push(`✓ Hostname verified; expires in ${daysUntilExpiry} days`);
          }

          done({
            valid: isValid,
            issuer,
            subject: cert.subject?.CN,
            protocol: tlsProtocol,
            validFrom: cert.valid_from,
            validTo: cert.valid_to,
            daysUntilExpiry,
            score,
            maxScore: 15,
            status,
            deductions,
            findings
          });
        }
      );

      socket.setTimeout(3000);

      socket.on('error', (error) => {
        socket.destroy();
        done({
          valid: false,
          error: error.message,
          score: 0,
          maxScore: 15,
          status: 'danger',
          findings: [`✗ SSL/TLS verification failed: ${error.message} (-15 pts)`]
        });
      });

      socket.on('timeout', () => {
        socket.destroy();
        done({
          valid: false,
          error: 'Connection timeout',
          score: 5,
          maxScore: 15,
          status: 'warning',
          findings: ['⚠ SSL/TLS handshake timed out after 3000ms (-10 pts)']
        });
      });
    });
  } catch (error) {
    return {
      valid: false,
      error: error.message,
      score: 0,
      maxScore: 15,
      status: 'danger',
      findings: [`✗ SSL check error: ${error.message} (-15 pts)`]
    };
  }
}

// Domain lexical analysis
async function checkDomainAge(url) {
  try {
    const urlObj = new URL(url.startsWith('http') ? url : `https://${url}`);
    const domain = urlObj.hostname;
    const domainInfo = extractApexDomain(url);

    // If hostname is an IP literal, treat as highly suspicious
    const isIp = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(domain) || /^\[[0-9a-f:]+\]$/.test(domain);
    if (isIp) {
      return {
        domain,
        score: 0,
        maxScore: 10,
        status: 'danger',
        deductions: [
          {
            reason: 'IP address used instead of a registered domain',
            penalty: 10
          }
        ],
        findings: ['✗ Raw IP address used instead of a registered domain (-10 pts)']
      };
    }
    const suspiciousPatterns = [
      { regex: /\d{4,}/, label: 'Long numeric sequence in domain', penalty: 3 },
      { regex: /-{2,}/, label: 'Multiple consecutive hyphens in domain', penalty: 3 },
      { regex: /[a-z]{20,}/, label: 'Unusually long domain label (20+ chars)', penalty: 3 },
      { regex: /\.(tk|ml|ga|cf|gq)$/i, label: 'High-risk free TLD (.tk/.ml/.ga/.cf/.gq)', penalty: 3 }
    ];

    let score = 10;
    let status = 'safe';
    const warnings = [];
    const findings = [];

    for (const rule of suspiciousPatterns) {
      if (rule.regex.test(domain)) {
        const applied = Math.min(score, rule.penalty);
        score -= applied;
        warnings.push(rule.label);
        findings.push(`⚠ ${rule.label} (-${applied} pts)`);
      }
    }

    if (score < 7) status = 'warning';
    if (score < 4) status = 'danger';

    if (findings.length === 0) {
      const tldLabel = domainInfo.publicSuffix ? `.${domainInfo.publicSuffix}` : 'standard TLD';
      findings.push(`✓ Clean TLD (${tldLabel}) and domain structure (${domainInfo.apexDomain || domain})`);
      findings.push('✓ No suspicious numeric runs, excessive hyphens, or high-risk lexical patterns');
    }

    return {
      domain,
      score: Math.max(0, score),
      maxScore: 10,
      status,
      warnings,
      findings
    };
  } catch (error) {
    return {
      error: error.message,
      score: 5,
      maxScore: 10,
      status: 'warning',
      findings: [`⚠ Domain lexical analysis error: ${error.message} (-5 pts)`]
    };
  }
}

// WHOIS lookup (optional -- requires WHOIS_API_KEY in .env)
async function fetchWhois(url) {
  const apiKey = process.env.WHOIS_API_KEY;

  if (!apiKey) {
    return {
      available: false,
      score: 0,
      maxScore: 10,
      status: 'warning',
      reason: 'WHOIS API key not configured'
    };
  }

  try {
    const domain = extractApexDomain(url).apexDomain;
    if (!domain) {
      return {
        available: false,
        score: 10,
        maxScore: 10,
        status: 'warning',
        reason: 'Invalid domain for WHOIS lookup'
      };
    }

    const whoisUrl = `https://www.whoisxmlapi.com/whoisserver/WhoisService?domainName=${encodeURIComponent(domain)}&apiKey=${apiKey}&outputFormat=JSON`;

    const { response: res, cleanup } = await fetchWithTimeout(whoisUrl, {}, DEFAULT_REQUEST_TIMEOUT_MS);
    let data;
    try {
      data = await res.json();
    } finally {
      cleanup();
    }

    const parsed = data.WhoisRecord || {};
    const parsedDates = parsed.registryDataParsed || parsed.registryData || {};
    const created = parsedDates.createdDateNormalized || parsed.createdDate || null;

    let createdTs = null;
    if (created) {
      const d = new Date(created);
      if (!isNaN(d)) createdTs = d.getTime();
    }

    return {
      available: true,
      domain,
      createdDate: created,
      score: createdTs ? 10 : 5,
      maxScore: 10,
      status: createdTs ? 'safe' : 'warning'
    };

  } catch (error) {
    console.error('WHOIS error:', error.message);
    return {
      available: false,
      score: 0,
      maxScore: 10,
      status: 'warning',
      reason: 'WHOIS lookup failed or timed out'
    };
  }
}

// Content analysis is provided by ./lib/contentAnalyzer
// Redirect chain analysis (consumes preflight redirectChain when provided)
async function analyzeRedirects(url, preflight = null) {
  let redirects = [];
  let hasJsRedirect = false;
  let hasMetaRefresh = false;

  if (preflight && preflight.reachable === false && (!Array.isArray(preflight.redirectChain) || preflight.redirectChain.length === 0)) {
    return {
      redirectCount: 0,
      redirects: [],
      hasJsRedirect: false,
      hasMetaRefresh: false,
      score: 0,
      maxScore: 10,
      status: 'skipped',
      findings: ['ℹ Target blocked or did not respond to HTTP probe — excluded from score calculation']
    };
  }

  if (preflight && Array.isArray(preflight.redirectChain)) {
    redirects = preflight.redirectChain;
    hasJsRedirect = Boolean(preflight.hasJsRedirect);
    hasMetaRefresh = Boolean(preflight.hasMetaRefresh);
  } else {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    try {
      let currentUrl = url.startsWith('http') ? url : `https://${url}`;
      let maxRedirects = 5;

      while (maxRedirects > 0) {
        const response = await fetch(currentUrl, {
          redirect: 'manual',
          signal: controller.signal
        });

        const location = response.headers.get('location');
        if (response.body && typeof response.body.destroy === 'function') {
          response.body.destroy();
        }
        if (location && (response.status >= 300 && response.status < 400)) {
          const nextUrl = location.startsWith('http') ? location : new URL(location, currentUrl).href;
          redirects.push({
            from: currentUrl,
            to: nextUrl,
            status: response.status,
            type: 'http'
          });
          currentUrl = nextUrl;
          maxRedirects--;
        } else {
          break;
        }
      }
    } catch (error) {
      return {
        error: error.message,
        score: 0,
        maxScore: 10,
        status: 'skipped',
        findings: [`ℹ Redirect inspection unavailable (${error.message}) — excluded from total score`]
      };
    } finally {
      clearTimeout(timer);
    }
  }

  let score = 10;
  let status = 'safe';
  const deductions = [];
  const findings = [];

  if (redirects.length > 3) {
    const chainPenalty = redirects.length > 5 ? 6 : 3;
    const applied = Math.min(score, chainPenalty);
    score -= applied;
    deductions.push({
      reason: 'Excessive redirect chain detected',
      penalty: applied
    });
    findings.push(`⚠ ${redirects.length} redirect hops detected (-${applied} pts)`);
  }

  if (hasJsRedirect) {
    const applied = Math.min(score, 2);
    score -= applied;
    deductions.push({
      reason: 'Client-side JS redirect detected',
      penalty: applied
    });
    findings.push(`⚠ Client-side JS redirect detected (-${applied} pts)`);
  } else if (hasMetaRefresh) {
    const applied = Math.min(score, 2);
    score -= applied;
    deductions.push({
      reason: 'Meta refresh redirect detected',
      penalty: applied
    });
    findings.push(`⚠ Meta refresh redirect detected (-${applied} pts)`);
  }

  // Check for suspicious redirect destinations and IP destinations
  for (const redirect of redirects) {
    try {
      const toHost = new URL(redirect.to).hostname;
      if (toHost.includes('bit.ly') || toHost.includes('tinyurl') || toHost.includes('t.co')) {
        const applied = Math.min(score, 2);
        score -= applied;
        redirect.suspicious = 'known shortener';
        findings.push(`⚠ Redirect passes through URL shortener (${toHost}) (-${applied} pts)`);
      }
      if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(toHost) || /^\[[0-9a-f:]+\]$/.test(toHost)) {
        const applied = Math.min(score, 3);
        score -= applied;
        deductions.push({
          reason: 'Redirect leads to IP-based destination',
          penalty: applied
        });
        const ptsNote = applied > 0 ? ` (-${applied} pts)` : ' (cap reached)';
        if (!findings.some(f => f.includes(`(${toHost})`))) {
          findings.push(`✗ Redirect leads to raw IP destination (${toHost})${ptsNote}`);
        }
      }
    } catch {}
  }

  if (score < 7) status = 'warning';
  if (score < 4) status = 'danger';

  if (findings.length === 0) {
    if (redirects.length === 0) {
      findings.push('✓ Direct resolution (0 HTTP redirects)');
      findings.push('✓ No redirect chain or IP redirect destination detected');
    } else {
      findings.push(`✓ ${redirects.length} clean HTTP redirect hop(s) resolved without suspicious targets`);
    }
  }

  return {
    redirectCount: redirects.length,
    redirects,
    hasJsRedirect,
    hasMetaRefresh,
    score: Math.max(0, score),
    maxScore: 10,
    status,
    deductions,
    findings
  };
}

// Headers security check (evaluates final destination headers when preflight provided)
async function checkSecurityHeaders(url, preflight = null) {
  let cleanup = () => {};
  try {
    let headers = preflight?.headers || null;
    if (!headers && preflight && preflight.reachable === false) {
      return {
        score: 0,
        maxScore: 10,
        status: 'skipped',
        findings: ['ℹ Target blocked or did not respond to HTTP probe — excluded from score calculation']
      };
    }
    if (!headers) {
      const result = await fetchWithTimeout(
        url.startsWith('http') ? url : `https://${url}`,
        {
          method: 'GET',
          redirect: 'follow',
          headers: {
            'User-Agent':
              'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36'
          }
        },
        DEFAULT_REQUEST_TIMEOUT_MS
      );
      cleanup = result.cleanup;
      const response = result.response;
      headers = response.headers;
      if (response.body && typeof response.body.destroy === 'function') {
        response.body.destroy();
      }
    }

    let score = 0;
    const maxScore = 10;
    const findings = [];

    const securityHeaders = {
      'strict-transport-security': 2,
      'x-content-type-options': 1,
      'x-frame-options': 1,
      'x-xss-protection': 1,
      'content-security-policy': 3,
      'referrer-policy': 1,
      'permissions-policy': 1
    };

    for (const [header, points] of Object.entries(securityHeaders)) {
      if (headers.get(header)) {
        score += points;
        findings.push(`✓ ${header}`);
      } else {
        const prefix = points >= 2 ? '✗' : '⚠';
        findings.push(`${prefix} Missing ${header} (-${points} pt${points > 1 ? 's' : ''})`);
      }
    }

    score = Math.min(score, maxScore);
    let status = 'safe';
    if (score < 7) status = 'warning';
    if (score < 4) status = 'danger';

    return {
      score,
      maxScore,
      status,
      findings
    };
  } catch (error) {
    return {
      error: error.message,
      score: 0,
      maxScore: 10,
      status: 'skipped',
      findings: [`ℹ Security headers check unavailable (${error.message}) — excluded from total score`]
    };
  } finally {
    cleanup();
  }
}
// Main scan endpoint
app.post('/api/scan', async (req, res) => {
  const { url, source } = req.body;
  
  if (!url) {
    return res.status(400).json({ error: 'URL is required' });
  }
  
  // Phase 0: URL reachability check (HTTP-based)
  let normalizedUrl;
  try {
    normalizedUrl = url.startsWith('http') ? url : `https://${url}`;
    new URL(normalizedUrl); // validation
  } catch {
    return res.status(400).json({
      error: 'INVALID_URL',
      message: 'Provided URL is not a valid URL'
    });
  }

  // Localhost / Private IP Guard (short-circuit before external APIs)
  const localCheck = await checkLocalOrPrivateTarget(normalizedUrl);
  if (localCheck.isLocal) {
    return res.status(200).json({
      url: normalizedUrl,
      overallStatus: 'local',
      isLocal: true,
      totalScore: 100,
      maxTotalScore: 100,
      percentage: 100,
      message: localCheck.reason,
      phases: {
        preflight: {
          name: 'Local / Private Network Guard',
          status: 'local',
          score: 100,
          maxScore: 100,
          reason: localCheck.reason,
          findings: [`ℹ ${localCheck.reason}`]
        }
      }
    });
  }

  const reachability = await checkURLReachability(normalizedUrl);

  const preflightHttpStatus = reachability.statusCode ?? reachability.status;
  if (preflightHttpStatus === 404 || preflightHttpStatus === 410) {
    const notFoundLabel = preflightHttpStatus === 410 ? 'HTTP 410 Gone' : 'HTTP 404 Not Found';
    const notFoundMsg = `The entered URL doesn't exist (${notFoundLabel})`;
    return res.status(200).json({
      url: normalizedUrl,
      finalUrl: reachability.finalUrl || normalizedUrl,
      overallStatus: 'not_found',
      statusCode: preflightHttpStatus,
      error: notFoundMsg,
      message: notFoundMsg,
      phases: {
        reachability: {
          name: 'URL Reachability Check',
          status: 'invalid',
          statusCode: preflightHttpStatus,
          score: 0,
          maxScore: 0,
          reason: notFoundMsg
        }
      }
    });
  }

  if (!reachability.exists) {
    return res.status(200).json({
      overallStatus: 'invalid',
      phases: {
        reachability: {
          name: 'URL Reachability Check',
          status: 'invalid',
          score: 0,
          maxScore: 0,
          reason: reachability.dnsFailed
            ? (reachability.probeReason || 'Domain does not exist (DNS lookup failed)')
            : reachability.status === 404 || reachability.status === 410
              ? "The entered URL doesn't exist"
              : (reachability.probeReason || 'The URL is unreachable or not responding')
        }
      }
    });
  }

  const finalUrl = reachability.finalUrl || normalizedUrl;
  const finalLocalCheck = finalUrl !== normalizedUrl
    ? await checkLocalOrPrivateTarget(finalUrl)
    : { isLocal: false };
  if (finalLocalCheck.isLocal) {
    return res.status(200).json({
      url: normalizedUrl,
      finalUrl,
      overallStatus: 'local',
      isLocal: true,
      totalScore: 100,
      maxTotalScore: 100,
      percentage: 100,
      message: finalLocalCheck.reason,
      phases: {
        preflight: {
          name: 'Local / Private Network Guard',
          status: 'local',
          score: 100,
          maxScore: 100,
          reason: finalLocalCheck.reason,
          findings: [`ℹ ${finalLocalCheck.reason}`]
        }
      }
    });
  }

  normalizedUrl = canonicalizeUrl(normalizedUrl);
  const cached = getCachedScan(normalizedUrl);

  const currentCapabilities = {
    vt: Boolean(process.env.VIRUSTOTAL_API_KEY),
    abuse: Boolean(process.env.ABUSEIPDB_API_KEY),
    ml: isModelAvailable()
  };
  const cachedCaps = cached?.metadata?.capabilities;
  const capabilitiesMatch =
    cachedCaps &&
    cachedCaps.vt === currentCapabilities.vt &&
    cachedCaps.abuse === currentCapabilities.abuse &&
    cachedCaps.ml === currentCapabilities.ml;

  if (cached && cached.metadata && cached.metadata.phases && capabilitiesMatch) {
    const cachedPhases = cached.metadata.phases;
    for (const phase of Object.values(cachedPhases)) {
      ensurePhaseFindings(phase);
    }
    return res.json({
      url: normalizedUrl,
      cached: true,
      cachedAgeSeconds: Math.floor(cached.ageMs / 1000),
      totalScore: cached.metadata.totalScore ?? cached.confidence,
      maxTotalScore: cached.metadata.maxTotalScore ?? 100,
      percentage: cached.confidence,
      overallStatus: cached.verdict,
      message: 'Result served from cache (within 24 hours)',
      phases: cachedPhases
    });
  }

  // Phase 1: Whitelist check (fast)
  const whitelistMatch = rulesManager.isWhitelisted(finalUrl) || rulesManager.isWhitelisted(url);

  if (whitelistMatch) {
    console.log(`Whitelist hit for ${url} (source: ${whitelistMatch.source || 'local'}) - skipping checks`);
    const results = {
      url,
      timestamp: new Date().toISOString(),
      phases: {
        whitelist: { name: 'Whitelist Check', score: 100, maxScore: 100, status: 'safe', reason: 'Whitelisted domain', evidence: whitelistMatch }
      },
      totalScore: 100,
      maxTotalScore: 100,
      percentage: 100,
      overallStatus: 'safe'
    };

    return res.json(results);
  }

  // Phase 2: Local blacklist (fast)
  const blacklistMatch = rulesManager.isBlacklisted(finalUrl) || rulesManager.isBlacklisted(url);
  if (blacklistMatch) {
    console.log(`Local blacklist hit for ${url} (source: ${blacklistMatch.source || 'local'}) - blocked`);
    const results = {
      url,
      timestamp: new Date().toISOString(),
      phases: {
        localBlacklist: { name: 'Local Blacklist', score: 0, maxScore: 100, status: 'danger', reason: 'Blacklisted', evidence: blacklistMatch }
      },
      totalScore: 0,
      maxTotalScore: 100,
      percentage: 0,
      overallStatus: 'danger'
    };
    return res.json(results);
  }
  
  const scanId = crypto.randomUUID();
  
  console.log(`\n🔍 Scan ${scanId} started for: ${url} (from ${source || 'website'})`);
  
  // Store scan as pending (in-memory)
  scansStore.set(scanId, {
    id: scanId,
    userId: null,
    url,
    status: 'pending',
    created_at: new Date().toISOString(),
    source: source || 'website'
  });
  
  const results = {
    scanId,
    url,
    finalUrl,
    redirected: finalUrl !== normalizedUrl && finalUrl !== url,
    timestamp: new Date().toISOString(),
    phases: {},
    source: source || 'website'
  };
  
try {
    const unwrap = (settled, fallback) =>
      settled.status === 'fulfilled'
        ? settled.value
        : { ...fallback, error: settled.reason?.message || 'Check failed' };

    const [
      vtSettled,
      abuseSettled,
      sslSettled,
      domainAgeSettled,
      contentSettled,
      redirectsSettled,
      headersSettled,
      rdapSettled,
      feedSettled
    ] = await Promise.allSettled([
      scanWithVirusTotal(finalUrl),
      checkWithAbuseIPDB(finalUrl),
      checkSSL(finalUrl),
      checkDomainAge(finalUrl),
      analyzeContent(finalUrl, { preflight: reachability }),
      analyzeRedirects(url, reachability),
      checkSecurityHeaders(finalUrl, reachability),
      rdapLookup(finalUrl),
      checkFeedIntelligence(finalUrl)
    ]);

    const virusTotal = unwrap(vtSettled, { score: 0, maxScore: 25, status: 'skipped', available: false });
    const abuseIPDB = unwrap(abuseSettled, { score: 0, maxScore: 15, status: 'skipped', available: false });
    const ssl = unwrap(sslSettled, { score: 0, maxScore: 15, status: 'warning', valid: false });
    const domainAge = unwrap(domainAgeSettled, { score: 10, maxScore: 10, status: 'warning' });
    const contentRaw = unwrap(contentSettled, { score: 0, maxScore: 15, status: 'skipped', findings: [] });
    const redirects = unwrap(redirectsSettled, { score: 10, maxScore: 10, status: 'warning', redirectCount: 0, redirects: [] });
    const securityHeaders = unwrap(headersSettled, { score: 0, maxScore: 10, status: 'skipped', findings: [] });
    const rdap = unwrap(rdapSettled, { available: false, ageStatus: 'unknown', ageInDays: null, registeredDate: null, riskPoints: 0, score: 10, maxScore: 10, status: 'warning', deductions: [] });
    const feedReputation = unwrap(feedSettled, { score: 25, maxScore: 25, status: 'safe', findings: [] });

    // Dual-mode ML: uses Hybrid (Group A+B) when HTML was fetched cleanly, otherwise Lexical (Group A)
    const htmlForMl = contentRaw.html || (reachability.reachable !== false && reachability.status < 400 ? reachability.html : null);
    const mlClassification = await classifyUrl(finalUrl, {
      html: htmlForMl,
      statusCode: reachability.reachable === false ? null : reachability.status
    });

    // Calibrate ML deduction on established domains (>= 365 days) with clean external reputation
    const isEstablishedDomain = typeof rdap?.ageInDays === 'number' && rdap.ageInDays >= 365;
    const vtClean = (virusTotal?.malicious || 0) === 0 && virusTotal?.status !== 'danger';
    const abuseClean = (abuseIPDB?.abuseConfidenceScore || 0) <= 20;
    const feedsClean = !feedReputation?.blocked && !feedReputation?.ipBlocked;

    if (
      mlClassification.available &&
      typeof mlClassification.score === 'number' &&
      mlClassification.score < 6 &&
      isEstablishedDomain &&
      vtClean &&
      abuseClean &&
      feedsClean
    ) {
      const ageYears = Math.floor(rdap.ageInDays / 365);
      mlClassification.score = 6;
      mlClassification.status = 'warning';
      mlClassification.verdict = 'suspicious';
      mlClassification.calibratedForEstablishedDomain = true;
      mlClassification.findings = [
        `⚠ Elevated lexical/form complexity on established domain (${ageYears} yrs old) (-4 pts)`
      ];
    }

    const { html: _omitHtml, ...content } = contentRaw;

    results.phases = {
      virusTotal: { name: 'VirusTotal Analysis', ...virusTotal },
      abuseIPDB: { name: 'AbuseIPDB Check', ...abuseIPDB },
      ssl: { name: 'SSL Certificate', ...ssl },
      domainAge: { name: 'Domain Analysis', ...domainAge },
      content: { name: 'Content Analysis', ...content },
      redirects: { name: 'Redirect Analysis', ...redirects },
      securityHeaders: { name: 'Security Headers', ...securityHeaders },
      rdap: { name: 'RDAP Registry Lookup', ...rdap },
      feedReputation: { name: 'Feed Threat Intelligence', ...feedReputation },
      mlClassification: { name: 'Lexical ML Classifier', ...mlClassification }
    };

  const domain = extractApexDomain(finalUrl).hostname || finalUrl;
  const heuristicContext = buildHeuristicContext(finalUrl, {
    domain,
    ssl,
    content,
    rdap,
    redirects,
    securityHeaders,
    abuseIPDB
  });

  const heuristicsResult = heuristicsManager.evaluate(finalUrl, heuristicContext);

  results.phases.heuristics = {
    name: 'Heuristic Rules',
    ...heuristicsResult,
    deductions: (heuristicsResult.findings || [])
      .filter(f => f && typeof f === 'object' && typeof f.scoreImpact === 'number')
      .map(f => ({
        reason: f.description || f.id,
        penalty: f.scoreImpact
      }))
  };

    // Enforce explicit findings on every phase before scoring/returning
    for (const phase of Object.values(results.phases)) {
      ensurePhaseFindings(phase);
    }
  
    // Calculate total score (excluding skipped/offline checks)
    let totalScore = 0;
    let maxTotalScore = 0;
    
    for (const phase of Object.values(results.phases)) {
      if (phase.status === 'skipped') continue;
      totalScore += phase.score || 0;
      maxTotalScore += phase.maxScore || 0;
    }
    
    results.totalScore = totalScore;
    results.maxTotalScore = maxTotalScore;
    results.percentage = maxTotalScore > 0 ? Math.round((totalScore / maxTotalScore) * 100) : 100;
    
    const isVtMalicious = results.phases.virusTotal?.mandate === 'malicious';
    const isFeedBlocked = results.phases.feedReputation?.mandate === 'malicious';

    if (isVtMalicious || isFeedBlocked) {
      if (isVtMalicious) {
        try {
          learnFromVirusTotal(url, {
            virusTotal: results.phases.virusTotal,
            content,
            redirects,
            domain,
            abuseIPDB,
            ssl
          });
        } catch (e) {
          console.warn('Heuristic learning failed:', e.message);
        }
      }
      results.overallStatus = 'danger';
      results.percentage = Math.min(results.percentage, 20);

      results.securityDecision = {
        action: 'BLOCK',
        reason: isFeedBlocked 
          ? `Blocked by threat intelligence feed: ${results.phases.feedReputation.source} (${results.phases.feedReputation.threat_type})`
          : 'VirusTotal flagged malicious by at least one antivirus engine',
        confidence: 'HIGH'
      };
    }
    else{
    // Determine overall status
      if (results.percentage >= 80) {
        results.overallStatus = 'safe';
      } else if (results.percentage >= 50) {
        results.overallStatus = 'warning';
      } else {
        results.overallStatus = 'danger';
      }
    }
    
    // Store completed scan
    const entry = scansStore.get(scanId) || {};
    entry.status = 'completed';
    entry.scan_result = results;
    entry.completed_at = new Date().toISOString();
    scansStore.set(scanId, entry);
    
    console.log(`✅ Scan complete. Score: ${results.percentage}% (${results.overallStatus})`);
    upsertScan(
      normalizedUrl,
      results.overallStatus,
      results.percentage,
      {
        score: results.percentage,
        totalScore: results.totalScore,
        maxTotalScore: results.maxTotalScore,
        phases: results.phases,
        capabilities: {
          vt: Boolean(process.env.VIRUSTOTAL_API_KEY),
          abuse: Boolean(process.env.ABUSEIPDB_API_KEY),
          ml: isModelAvailable()
        },
        blocked: results.overallStatus === 'danger',
        source: 'full-scan'
      }
    );
    if (results.overallStatus === 'danger') {
      setImmediate(() => {
        try {
          const hostname = new URL(normalizedUrl).hostname;

          if (!rulesManager.ruleExists('blacklist', 'domain', hostname)) {
            rulesManager.addRule({
              id: crypto.randomUUID(),
              type: 'blacklist',
              selector: 'domain',
              value: hostname,
              source: 'auto-learning',
              confidence: 0.85,
              evidence: { reason: 'Repeated malicious verdict' },
              enabled: 0 // REVIEW REQUIRED
            });
          }
        } catch (e) {
          console.warn('Auto-learning failed:', e.message);
        }
      });
    }


    res.json(results);
  } catch (error) {
    console.error('Scan error:', error);
    const entry = scansStore.get(scanId) || {};
    entry.status = 'failed';
    entry.failed_at = new Date().toISOString();
    scansStore.set(scanId, entry);
    res.status(500).json({ error: 'Scan failed', scanId });
  }
});

// Public scan history (in-memory)
app.get('/api/scans', (req, res) => {
  const limit = Number(req.query.limit || 50);
  const scans = Array.from(scansStore.values())
    .sort((a,b) => new Date(b.created_at) - new Date(a.created_at))
    .slice(0, limit)
    .map(s => ({ id: s.id, url: s.url, status: s.status, created_at: s.created_at, scan_result: s.scan_result || null }));
  res.json(scans);
});

// Get specific scan details (public)
app.get('/api/scans/:scanId', (req, res) => {
  const { scanId } = req.params;
  const row = scansStore.get(scanId);
  if (!row) return res.status(404).json({ error: 'Scan not found' });
  res.json({ ...row, scan_result: row.scan_result || null });
});

// Real-time scan endpoint (from extension)
app.post('/api/scan/realtime', verifyExtensionToken, async (req, res) => {
  const { url, source } = req.body;
  
  if (!url) {
    return res.status(400).json({ error: 'URL is required' });
  }

  // Validate URL and DNS before doing any work
  const dns = require('dns').promises;
  let hostname;
  try {
    hostname = new URL(url.startsWith('http') ? url : `https://${url}`).hostname;
  } catch (err) {
    return res.status(400).json({ error: 'Invalid URL', message: 'Provided URL is not a valid URL' });
  }

  const localRealtime = await checkLocalOrPrivateTarget(url);
  if (localRealtime.isLocal) {
    return res.json({
      verdict: 'ALLOW',
      overallStatus: 'local',
      isLocal: true,
      riskScore: 100,
      reason: localRealtime.reason
    });
  }

  try {
    const reachability = await checkURLReachability(
    url.startsWith('http') ? url : `https://${url}`
  );

  const realtimeHttpStatus = reachability.statusCode ?? reachability.status;
  if (realtimeHttpStatus === 404 || realtimeHttpStatus === 410) {
    const notFoundLabel = realtimeHttpStatus === 410 ? 'HTTP 410 Gone' : 'HTTP 404 Not Found';
    const notFoundMsg = `The entered URL doesn't exist (${notFoundLabel})`;
    return res.json({
      verdict: 'ALLOW',
      overallStatus: 'not_found',
      statusCode: realtimeHttpStatus,
      error: notFoundMsg,
      reason: notFoundMsg
    });
  }

  if (!reachability.exists) {
    return res.json({
      verdict: 'ALLOW',
      reason: 'URL unreachable',
      overallStatus: 'warning'
    });
  }

  } catch (err) {
    return res.status(404).json({
      error: 'DNS_PROBE_POSSIBLE',
      message: "This site can’t be reached",
      details: `${hostname}'s DNS address could not be found. Diagnosing the problem.`,
      uiHint: 'DNS_NOT_FOUND',
      overallStatus: 'danger'
    });
  }

  const scanId = crypto.randomUUID();
  
  console.log(`\n🔍 Extension scan ${scanId} for: ${url}`);
  
  // Store extension scan (in-memory)
  scansStore.set(scanId, {
    id: scanId,
    userId: null,
    url,
    status: 'pending',
    created_at: new Date().toISOString(),
    source: 'extension'
  });
  
  const results = {
    scanId,
    url,
    timestamp: new Date().toISOString(),
    source: 'extension'
  };
  
  try {
    // Fast local checks
    const feedReputation = await checkFeedIntelligence(url);
    const mlClassification = await classifyUrl(url);

    results.feedReputation = feedReputation;
    results.mlClassification = mlClassification;

    // Quick analysis for extension (with timeouts)
    const timeout = (promise, ms) => Promise.race([
      promise,
      new Promise((_, reject) => setTimeout(() => reject(new Error('Timeout')), ms))
    ]);
    
    const [virusTotal, abuseIPDB] = await Promise.allSettled([
      timeout(scanWithVirusTotal(url), 3000),
      timeout(checkWithAbuseIPDB(url), 3000)
    ]);
    
    results.virusTotal = virusTotal.status === 'fulfilled' ? virusTotal.value : { error: 'Timeout' };
    results.abuseIPDB = abuseIPDB.status === 'fulfilled' ? abuseIPDB.value : { error: 'Timeout' };
    
    let riskScore = 100;
    if (feedReputation.blocked) {
      riskScore = 0; // Force immediate block
    } else {
      if (results.virusTotal.malicious > 0) riskScore -= 25;
      if (results.virusTotal.suspicious > 0) riskScore -= 10;
      if (results.abuseIPDB.abuseConfidenceScore > 50) riskScore -= 15;
      
      // Deduct based on local ML prediction
      if (mlClassification.available) {
        if (mlClassification.verdict === 'phishing') {
          riskScore -= Math.round(40 * mlClassification.phishingProbability);
        } else if (mlClassification.verdict === 'malware') {
          riskScore -= Math.round(40 * mlClassification.malwareProbability);
        }
      }
    }
    
    results.riskScore = Math.max(0, Math.min(100, riskScore));
    results.verdict = riskScore < 30 ? 'BLOCK' : riskScore < 60 ? 'WARN' : 'ALLOW';
    
    // Store result
    const entry = scansStore.get(scanId) || {};
    entry.status = 'completed';
    entry.scan_result = results;
    entry.completed_at = new Date().toISOString();
    scansStore.set(scanId, entry);
    
    res.json(results);
  } catch (error) {
    console.error('Extension scan error:', error);
    const entry = scansStore.get(scanId) || {};
    entry.status = 'failed';
    entry.failed_at = new Date().toISOString();
    scansStore.set(scanId, entry);
    res.status(500).json({ error: 'Scan failed', scanId, verdict: 'ALLOW' });
  }
});

// Health check endpoint
app.get('/api/health', (req, res) => {
  res.json({ 
    status: 'ok', 
    timestamp: new Date().toISOString(),
    hasVirusTotalKey: !!process.env.VIRUSTOTAL_API_KEY,
    hasAbuseIPDBKey: !!process.env.ABUSEIPDB_API_KEY,
    hasWhoisKey: !!process.env.WHOIS_API_KEY,
    rulesCount: rulesManager.count(),
    heuristicsCount: (heuristicsManager.getAll().rules || []).length
  });
});

// Rules management endpoints (basic)
app.get('/api/rules', (req, res) => {
  res.json({ status: 'ok', rules: rulesManager.getAll() });
});

// Heuristics listing for review
app.get('/api/heuristics', (req, res) => {
  res.json({ status: 'ok', heuristics: heuristicsManager.getAll() });
});

// Heuristics validation (checks for duplicates / unknown condition keys)
app.get('/api/heuristics/validate', (req, res) => {
  try {
    const problems = heuristicsManager.validate();
    res.json({ status: 'ok', problems });
  } catch (err) {
    res.status(500).json({ status: 'error', error: err.message });
  }
});

app.post('/api/rules/reload', (req, res) => {
  try {
    rulesManager.load();
    res.json({ status: 'ok', count: rulesManager.count() });
  } catch (err) {
    res.status(500).json({ status: 'error', error: err.message });
  }
});

// Global error handler — return JSON instead of HTML so clients always get machine-readable errors
app.use((err, req, res, next) => {
  console.error('Unhandled error:', err && (err.stack || err));
  if (res.headersSent) return next(err);
  const status = err && err.status ? err.status : 500;
  res.status(status).json({
    error: err && err.code ? err.code : 'INTERNAL_SERVER_ERROR',
    message: err && err.message ? err.message : 'An internal server error occurred'
  });
});

function ensurePhaseFindings(phase) {
  if (!phase || typeof phase !== 'object') return phase;
  const findings = Array.isArray(phase.findings) ? [...phase.findings] : [];

  if (phase.status === 'skipped') {
    if (findings.length === 0) {
      findings.push(`ℹ ${phase.name || 'Check'} skipped — excluded from total score calculation`);
    }
    phase.findings = findings;
    return phase;
  }

  const hasDeduction =
    typeof phase.score === 'number' &&
    typeof phase.maxScore === 'number' &&
    phase.score < phase.maxScore;

  if (hasDeduction) {
    const hasNegativeFinding = findings.some(f => {
      if (f && typeof f === 'object') return true;
      if (typeof f === 'string') return /^[✗⚠]/.test(f) || !f.startsWith('✓');
      return false;
    });

    if (!hasNegativeFinding) {
      const lost = phase.maxScore - phase.score;
      findings.push(`⚠ ${lost} point(s) deducted — inspect rule breakdown`);
    }
  } else if (findings.length === 0) {
    findings.push(`✓ ${phase.name || 'Check'} passed with full score`);
  }

  phase.findings = findings;
  return phase;
}

function buildHeuristicContext(url, { domain, ssl, content, rdap, redirects, securityHeaders, abuseIPDB } = {}) {
  const resolvedDomain = domain || extractApexDomain(url).hostname || url;
  const contentFindings = content?.findings || [];
  return {
    domain: resolvedDomain,
    ssl,
    content,
    rdap,
    whois: {
      createdDate: rdap?.registeredDate || null
    },
    redirects,
    securityHeaders,
    abuseIPDB,

    country: abuseIPDB?.countryCode?.toLowerCase(),
    asn_abuse_score: abuseIPDB?.abuseConfidenceScore,
    asn_bulletproof: abuseIPDB?.isBulletproof === true,

    redirect_count: redirects?.redirectCount ?? 0,
    redirect_to_ip: (redirects?.redirects || []).some(r => {
      try {
        return /^\d{1,3}(\.\d{1,3}){3}$/.test(new URL(r.to).hostname);
      } catch {
        return false;
      }
    }),
    redirect_via_shortener: (redirects?.redirects || []).some(r =>
      /bit\.ly|tinyurl|t\.co|goo\.gl/i.test(r.to)
    ),
    redirect_cross_tld: (redirects?.redirects || []).some(r => {
      try {
        return new URL(r.from).hostname.split('.').pop() !==
          new URL(r.to).hostname.split('.').pop();
      } catch {
        return false;
      }
    }),

    password_field: Boolean(
      content?.hasPasswordField ?? contentFindings.some(f => /password input/i.test(f))
    ),
    hidden_inputs: Boolean(
      content?.hiddenPasswordField ?? contentFindings.some(f => /hidden password/i.test(f))
    ),
    external_form_action: Boolean(
      content?.externalFormAction ?? contentFindings.some(f => /External form submission/i.test(f))
    ),
    js_redirect: Boolean(
      content?.jsRedirect ||
      redirects?.hasJsRedirect ||
      contentFindings.some(f => /JavaScript redirect/i.test(f))
    ),
    meta_refresh: Boolean(
      content?.metaRefresh ||
      redirects?.hasMetaRefresh ||
      contentFindings.some(f => /Meta refresh/i.test(f))
    ),
    login_form_detected: Boolean(
      content?.hasLoginForm ?? contentFindings.some(f => /login|sign in/i.test(f))
    ),
    auto_download: contentFindings.some(f => /automatic download/i.test(f))
  };
}

module.exports = {
  app,
  scanWithVirusTotal,
  ensurePhaseFindings,
  buildHeuristicContext,
  checkURLReachability,
  checkSSL,
  checkDomainAge,
  analyzeContent,
  analyzeRedirects,
  checkSecurityHeaders,
  extensionSessions
};

if (require.main === module) {
app.listen(PORT, () => {
  console.log(`
╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║               🛡️Guardian Link Backend Server              ║
║                                                           ║
║   Server running on: http://localhost:${PORT}             ║
║                                                           ║
║   Endpoints:                                              ║
║   - POST /api/extension/register     - Register extension ║
║   - GET  /api/extension/verify       - Verify connection  ║
║   - POST /api/scan                   - Scan URL (website) ║
║   - POST /api/scan/realtime          - Scan (extension)   ║
║   - GET  /api/scans                  - Get scan history   ║
║   - GET  /api/health                 - Check status       ║
║                                                           ║
╚═══════════════════════════════════════════════════════════╝ 
  `);
  
  console.log('API Keys configured:');
  console.log(`  VirusTotal: ${process.env.VIRUSTOTAL_API_KEY ? '✓' : '✗'}`);
  console.log(`  AbuseIPDB:  ${process.env.ABUSEIPDB_API_KEY ? '✓' : '✗'}`);
  console.log(`  WHOIS:      ${process.env.WHOIS_API_KEY ? '✓' : '✗'}`);

  // Start Feed Manager scheduler & Load ML model
  try {
    feedManager.startScheduler();
  } catch (err) {
    console.error('[Startup] Failed to start feed manager:', err.message);
  }
  loadModel();
});
}
