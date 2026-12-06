const defaultFetch = require('node-fetch');
const { extractApexDomain } = require('../domainUtils');

// RDAP bootstrap — auto-routes to authoritative registry RDAP servers via redirects
const RDAP_BOOTSTRAP_URL = 'https://rdap.org/domain/';

// In-memory cache keyed by registrable apex domain
const cache = new Map(); // apexDomain -> { data, expiresAt }
const CACHE_TTL_MS = 60 * 60 * 1000; // 1 hour for valid responses
const NEGATIVE_CACHE_TTL_MS = 60 * 1000; // 1 minute for 404/429 responses
const DEFAULT_TIMEOUT_MS = 3000;

function clearCache() {
  cache.clear();
}

function buildUnknownResult(domain, reason, extra = {}) {
  return {
    available: false,
    domain: domain || null,
    apexDomain: domain || null,
    ageStatus: 'unknown',
    registeredDate: null,
    expirationDate: null,
    lastChangedDate: null,
    ageInDays: null,
    daysUntilExpiry: null,
    registrar: null,
    statuses: [],
    riskPoints: 0,
    score: 10,
    maxScore: 10,
    status: 'warning',
    reason,
    deductions: [],
    findings: [`ℹ ${reason} — 0 risk points assigned`],
    ...extra
  };
}

async function rdapLookup(url, options = {}) {
  const fetchImpl = options.fetchImpl || defaultFetch;
  const timeoutMs = Number.isFinite(options.timeoutMs) ? options.timeoutMs : DEFAULT_TIMEOUT_MS;
  const skipCache = Boolean(options.skipCache);

  const domainInfo = extractApexDomain(url);

  if (domainInfo.isIp) {
    return buildUnknownResult(domainInfo.hostname, 'IP address has no domain registration', {
      isIp: true
    });
  }

  const apexDomain = domainInfo.apexDomain;
  if (!apexDomain) {
    return buildUnknownResult(null, 'Invalid domain or URL');
  }

  // Cache hit by apex domain
  if (!skipCache) {
    const cached = cache.get(apexDomain);
    if (cached && Date.now() < cached.expiresAt) {
      return cached.data;
    }
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetchImpl(`${RDAP_BOOTSTRAP_URL}${encodeURIComponent(apexDomain)}`, {
      signal: controller.signal,
      redirect: 'follow',
      headers: { Accept: 'application/rdap+json, application/json' }
    });

    if (!res.ok) {
      const reason =
        res.status === 429
          ? 'RDAP rate-limited (HTTP 429)'
          : res.status === 404
          ? 'RDAP record not found (HTTP 404)'
          : `RDAP returned HTTP ${res.status}`;

      const unknownResult = buildUnknownResult(apexDomain, reason, {
        httpStatus: res.status
      });

      if (!skipCache && (res.status === 404 || res.status === 429)) {
        cache.set(apexDomain, {
          data: unknownResult,
          expiresAt: Date.now() + NEGATIVE_CACHE_TTL_MS
        });
      }

      return unknownResult;
    }

    const data = await res.json();
    const result = parseRdapResponse(data, apexDomain);

    if (!skipCache) {
      const ttl = result.available ? CACHE_TTL_MS : NEGATIVE_CACHE_TTL_MS;
      cache.set(apexDomain, { data: result, expiresAt: Date.now() + ttl });
    }

    return result;
  } catch (err) {
    if (err && (err.name === 'AbortError' || err.name === 'TimeoutError')) {
      return buildUnknownResult(apexDomain, 'RDAP lookup timeout');
    }
    return buildUnknownResult(apexDomain, err?.message || 'RDAP lookup failed');
  } finally {
    clearTimeout(timer);
  }
}

function parseValidDate(rawDate) {
  if (!rawDate) return null;
  const parsed = new Date(rawDate);
  if (Number.isNaN(parsed.getTime())) return null;
  return parsed;
}

function parseRdapResponse(data, apexDomain) {
  const events = Array.isArray(data?.events) ? data.events : [];

  const registered = events.find(
    e => typeof e?.eventAction === 'string' && e.eventAction.toLowerCase() === 'registration'
  );
  const lastChanged = events.find(
    e => typeof e?.eventAction === 'string' && e.eventAction.toLowerCase() === 'last changed'
  );
  const expiration = events.find(
    e => typeof e?.eventAction === 'string' && e.eventAction.toLowerCase() === 'expiration'
  );

  const nowMs = Date.now();
  const parsedRegistered = parseValidDate(registered?.eventDate);
  // Reject future registration timestamps as invalid
  const registeredDate =
    parsedRegistered && parsedRegistered.getTime() <= nowMs ? parsedRegistered : null;

  const expirationDate = parseValidDate(expiration?.eventDate);

  // Domain age in days (strictly null if registration timestamp is missing or invalid)
  const ageInDays = registeredDate
    ? Math.max(0, Math.floor((nowMs - registeredDate.getTime()) / (1000 * 60 * 60 * 24)))
    : null;

  // Fail-safe: missing or unparseable registration timestamp returns unknown with 0 risk points
  if (ageInDays === null) {
    return buildUnknownResult(apexDomain, 'RDAP response missing valid registration event', {
      lastChangedDate: lastChanged?.eventDate || null,
      expirationDate: expirationDate ? expirationDate.toISOString() : null
    });
  }

  const daysUntilExpiry = expirationDate
    ? Math.floor((expirationDate.getTime() - nowMs) / (1000 * 60 * 60 * 24))
    : null;

  const registrar = data.entities?.find(e => Array.isArray(e?.roles) && e.roles.includes('registrar'));
  const registrarName =
    registrar?.vcardArray?.[1]?.find(f => f[0] === 'fn')?.[3] || 'Unknown';

  const statuses = Array.isArray(data.status) ? data.status : [];
  const isClientHold = statuses.includes('client hold');
  const isServerHold = statuses.includes('server hold');

  let riskPoints = 0;
  const deductions = [];
  const findings = [];

  const regDateStr = registeredDate.toISOString().slice(0, 10);
  const ageLabel =
    ageInDays >= 365
      ? `${Math.floor(ageInDays / 365)} year(s) old`
      : `${ageInDays} day(s) old`;

  if (ageInDays < 30) {
    riskPoints += 7;
    deductions.push({ reason: `Domain registered ${ageInDays} days ago (very new)`, penalty: 7 });
    findings.push(`✗ Newly registered domain: registered ${regDateStr} (${ageInDays} days old) (-7 pts)`);
  } else if (ageInDays < 180) {
    riskPoints += 3;
    deductions.push({ reason: `Domain registered ${ageInDays} days ago (relatively new)`, penalty: 3 });
    findings.push(`⚠ Relatively new domain: registered ${regDateStr} (${ageInDays} days old) (-3 pts)`);
  } else {
    findings.push(`✓ Registered on ${regDateStr} (${ageLabel}) via RDAP`);
  }

  if (daysUntilExpiry !== null && daysUntilExpiry < 14) {
    riskPoints += 4;
    deductions.push({ reason: `Domain expires in ${daysUntilExpiry} days`, penalty: 4 });
    findings.push(`⚠ Domain expires in ${daysUntilExpiry} days (-4 pts)`);
  }

  if (isClientHold || isServerHold) {
    riskPoints += 5;
    deductions.push({ reason: 'Domain is on registrar hold', penalty: 5 });
    findings.push(`✗ Domain is on registrar hold (${statuses.join(', ')}) (-5 pts)`);
  }

  if (registrarName && registrarName !== 'Unknown') {
    findings.push(`✓ Registrar: ${registrarName}`);
  }

  riskPoints = Math.min(10, riskPoints);
  const score = Math.max(0, 10 - riskPoints);
  const ageStatus =
    ageInDays < 7 ? 'newly_registered' : ageInDays < 30 ? 'recent' : 'established';

  return {
    available: true,
    domain: apexDomain,
    apexDomain,
    ageStatus,
    registeredDate: registeredDate.toISOString(),
    expirationDate: expirationDate ? expirationDate.toISOString() : null,
    lastChangedDate: lastChanged?.eventDate || null,
    ageInDays,
    daysUntilExpiry,
    registrar: registrarName,
    statuses,
    riskPoints,
    score,
    maxScore: 10,
    status: score >= 8 ? 'safe' : score >= 5 ? 'warning' : 'danger',
    deductions,
    findings
  };
}

module.exports = { rdapLookup, parseRdapResponse, clearCache };
