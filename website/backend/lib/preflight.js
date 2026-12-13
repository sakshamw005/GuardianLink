const defaultFetch = require('node-fetch');
const dns = require('dns').promises;

const BROWSER_USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';

const DEFAULT_HEADERS = {
  'User-Agent': BROWSER_USER_AGENT,
  Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
  'Accept-Language': 'en-US,en;q=0.9'
};

function normalizeIp(ip) {
  if (!ip || typeof ip !== 'string') return '';
  let clean = ip.trim().toLowerCase();
  if (clean.startsWith('[') && clean.endsWith(']')) {
    clean = clean.slice(1, -1);
  }
  const zoneIdx = clean.indexOf('%');
  if (zoneIdx !== -1) clean = clean.slice(0, zoneIdx);
  if (clean.startsWith('::ffff:')) {
    clean = clean.slice(7);
  }
  return clean;
}

function isPrivateOrLoopbackIP(rawIp) {
  const ip = normalizeIp(rawIp);
  if (!ip) return false;

  // IPv6 loopback, unspecified, link-local, unique local
  if (ip === '::1' || ip === '::' || ip === '0:0:0:0:0:0:0:1') return true;
  if (/^fe[89ab][0-9a-f]:/i.test(ip)) return true;
  if (/^f[cd][0-9a-f]{2}:/i.test(ip)) return true;

  // IPv4 checks
  const v4Match = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!v4Match) return false;
  const parts = v4Match.slice(1).map(Number);
  if (parts.some(n => n < 0 || n > 255)) return false;

  const [a, b] = parts;
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local
  if (a === 0) return true; // 0.0.0.0/8

  return false;
}

async function dnsLookupWithTimeout(hostname, timeoutMs = 2000) {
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

async function checkLocalOrPrivateTarget(inputUrl) {
  try {
    const normalized = /^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(inputUrl)
      ? inputUrl
      : `https://${inputUrl}`;
    const u = new URL(normalized);
    const hostname = u.hostname.toLowerCase();

    if (
      hostname === 'localhost' ||
      hostname.endsWith('.localhost') ||
      hostname.endsWith('.local')
    ) {
      return {
        isLocal: true,
        hostname,
        resolvedIp: '127.0.0.1',
        reason: 'Local / Private Network URL — external threat checks skipped'
      };
    }

    if (isPrivateOrLoopbackIP(hostname)) {
      return {
        isLocal: true,
        hostname,
        resolvedIp: normalizeIp(hostname),
        reason: 'Local / Private Network URL — external threat checks skipped'
      };
    }

    // Resolve DNS to catch hostnames pointing to loopback or RFC1918 IPs
    try {
      const addr = await dnsLookupWithTimeout(hostname, 2000);
      if (addr && isPrivateOrLoopbackIP(addr.address)) {
        return {
          isLocal: true,
          hostname,
          resolvedIp: addr.address,
          reason: `Local / Private Network URL (${hostname} resolves to ${addr.address}) — external threat checks skipped`
        };
      }
    } catch {
      // Ignore DNS failures here; reachability check will report unreachable
    }

    return { isLocal: false, hostname };
  } catch {
    return { isLocal: false, hostname: '' };
  }
}

function resolveCandidateUrl(rawTarget, baseUrl) {
  if (!rawTarget || typeof rawTarget !== 'string') return null;
  const trimmed = rawTarget.trim();
  if (!trimmed || trimmed.startsWith('#') || /^javascript:/i.test(trimmed) || /^mailto:/i.test(trimmed)) {
    return null;
  }
  try {
    const resolved = new URL(trimmed, baseUrl).href;
    if (!/^https?:\/\//i.test(resolved)) return null;
    if (resolved === baseUrl) return null;
    return resolved;
  } catch {
    return null;
  }
}

function extractMetaOrJsRedirect(html, currentUrl) {
  if (!html || typeof html !== 'string') return null;
  const snippet = html.slice(0, 250000);

  // 1. Meta refresh redirect
  const metaMatch = snippet.match(
    /<meta[^>]*http-equiv=["']?refresh["']?[^>]*content=["'][^"']*?\burl\s*=\s*['"]?([^"'\s>]+)/i
  ) || snippet.match(
    /<meta[^>]*content=["'][^"']*?\burl\s*=\s*['"]?([^"'\s>]+)[^>]*http-equiv=["']?refresh["']?/i
  );
  if (metaMatch && metaMatch[1]) {
    const resolved = resolveCandidateUrl(metaMatch[1], currentUrl);
    if (resolved) {
      return { type: 'meta_refresh', targetUrl: resolved };
    }
  }

  // 2. Inline <script> redirects
  const scripts = [];
  const scriptRegex = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = scriptRegex.exec(snippet)) !== null && scripts.length < 25) {
    if (m[1]) scripts.push(m[1]);
  }
  const scriptText = scripts.join('\n');

  if (scriptText) {
    // 2a. Direct string literal redirect
    const literalMatch = scriptText.match(
      /(?:(?:window|document|top|self)\.)?location(?:\.href)?\s*=\s*['"]([^'"]+)['"]|location\.(?:replace|assign)\(\s*['"]([^'"]+)['"]\s*\)/i
    );
    if (literalMatch) {
      const candidate = literalMatch[1] || literalMatch[2];
      const resolved = resolveCandidateUrl(candidate, currentUrl);
      if (resolved) {
        return { type: 'js_redirect', targetUrl: resolved };
      }
    }

    // 2b. Variable-based redirect (e.g. var alternative_url = ... || 'https://gen.xyz/'; location.replace(alternative_url))
    const varCallMatch = scriptText.match(
      /location\.(?:replace|assign)\(\s*([a-zA-Z_$][\w$]*)\s*\)|(?:(?:window|document|top|self)\.)?location(?:\.href)?\s*=\s*([a-zA-Z_$][\w$]*)\s*[;\n]/i
    );
    if (varCallMatch) {
      const varName = varCallMatch[1] || varCallMatch[2];
      const escapedVar = varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const assignRegex = new RegExp(
        `(?:var|let|const)?\\s*${escapedVar}\\s*=[^;\\n]*?['"](https?:\\/\\/[^'"]+)['"]`,
        'i'
      );
      const assignMatch = scriptText.match(assignRegex);
      if (assignMatch && assignMatch[1]) {
        const resolved = resolveCandidateUrl(assignMatch[1], currentUrl);
        if (resolved) {
          return { type: 'js_redirect', targetUrl: resolved };
        }
      }
    }

    // 2c. Redirect interstitial page with <noscript><a href="https://...">
    if (
      /location\.(?:replace|assign)\s*\(|location(?:\.href)?\s*=/i.test(scriptText) &&
      /<title[^>]*>[^<]*redirect/i.test(snippet)
    ) {
      const noscriptMatch = snippet.match(/<noscript\b[^>]*>([\s\S]*?)<\/noscript>/i);
      if (noscriptMatch) {
        const linkMatch = noscriptMatch[1].match(/<a[^>]*href=["'](https?:\/\/[^"']+)["']/i);
        if (linkMatch && linkMatch[1]) {
          const resolved = resolveCandidateUrl(linkMatch[1], currentUrl);
          if (resolved) {
            return { type: 'js_redirect', targetUrl: resolved };
          }
        }
      }
    }
  }

  return null;
}

async function fetchSingleHop(url, method, timeoutMs, fetchImpl) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method,
      redirect: 'manual',
      signal: controller.signal,
      headers: DEFAULT_HEADERS
    });
    let html = null;
    if (method === 'GET') {
      const contentType = (res.headers.get('content-type') || '').toLowerCase();
      if (!contentType || contentType.includes('text/html') || contentType.includes('application/xhtml') || contentType.includes('text/plain')) {
        const text = await res.text();
        html = text.slice(0, 500000);
      } else if (res.body && typeof res.body.destroy === 'function') {
        res.body.destroy();
      }
    } else if (res.body && typeof res.body.destroy === 'function') {
      res.body.destroy();
    }
    return {
      ok: res.ok,
      status: res.status,
      headers: res.headers,
      location: res.headers.get('location'),
      html
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Smart pre-flight reachability & redirect resolution:
 * - Starts with HEAD, upgrades to GET with browser UA when HEAD is blocked or body inspection is needed
 * - Follows up to 5 hops across HTTP 3xx, meta refresh, and JS redirects
 * - Captures finalUrl, redirectChain, finalHeaders, and finalHtml
 */
async function preflightResolve(inputUrl, options = {}) {
  const fetchImpl = options.fetchImpl || defaultFetch;
  const dnsImpl = options.dnsLookupImpl || dnsLookupWithTimeout;
  const timeoutMs = Number.isFinite(options.timeoutMs) ? options.timeoutMs : 5000;
  const maxHops = Number.isFinite(options.maxHops) ? options.maxHops : 5;

  let currentUrl;
  let parsedInitial;
  try {
    currentUrl = /^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(inputUrl)
      ? inputUrl
      : `https://${inputUrl}`;
    parsedInitial = new URL(currentUrl);
  } catch {
    return {
      exists: false,
      reachable: false,
      status: 'INVALID_URL',
      probeStatus: 'invalid_url',
      redirectChain: []
    };
  }

  // Step 1: Distinguish DNS failure (NXDOMAIN / ESERVFAIL) from HTTP probe blocks/timeouts
  const initialHost = parsedInitial.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const isIpLiteral =
    /^(?:\d{1,3}\.){3}\d{1,3}$/.test(initialHost) ||
    (initialHost.includes(':') && /^[0-9a-f:]+$/i.test(initialHost));

  if (!isIpLiteral && initialHost !== 'localhost' && !initialHost.endsWith('.localhost')) {
    try {
      await dnsImpl(initialHost, 2500);
    } catch (dnsErr) {
      const code = dnsErr?.code || '';
      if (
        code === 'ENOTFOUND' ||
        code === 'ESERVFAIL' ||
        code === 'ENODATA' ||
        code === 'EAI_NONAME'
      ) {
        return {
          exists: false,
          dnsFailed: true,
          reachable: false,
          status: 'DNS_NOT_FOUND',
          statusCode: null,
          probeStatus: 'dns_failed',
          probeReason: 'Domain does not exist (DNS lookup failed)',
          finalUrl: currentUrl,
          redirectChain: []
        };
      }
    }
  }

  const redirectChain = [];
  const visited = new Set([currentUrl]);
  let finalStatus = null;
  let finalHeaders = null;
  let finalHtml = null;
  let hasJsRedirect = false;
  let hasMetaRefresh = false;

  for (let hop = 0; hop <= maxHops; hop++) {
    let hopResult = null;

    // 2. Try HEAD first on each hop
    try {
      hopResult = await fetchSingleHop(currentUrl, 'HEAD', timeoutMs, fetchImpl);
    } catch (headErr) {
      // Fallback to GET if HEAD fails (some servers reset HEAD or exceed header limit)
      try {
        hopResult = await fetchSingleHop(currentUrl, 'GET', timeoutMs, fetchImpl);
      } catch (getErr) {
        // If we already resolved at least one valid redirect, stop gracefully
        if (hop > 0 && finalStatus) {
          break;
        }
        // DNS succeeded — do NOT abort the scan on HTTP probe failure / header overflow / timeout
        return {
          exists: true,
          reachable: false,
          status:
            getErr && (getErr.name === 'AbortError' || getErr.name === 'TimeoutError')
              ? 'TIMEOUT'
              : 'HTTP_PROBE_BLOCKED',
          statusCode: null,
          probeStatus: 'blocked_or_timeout',
          probeReason: getErr?.message || 'Target blocked or did not respond to HTTP probe',
          error: getErr?.message,
          finalUrl: currentUrl,
          headers: null,
          html: null,
          redirectChain,
          redirectCount: redirectChain.length,
          hasJsRedirect,
          hasMetaRefresh
        };
      }
    }

    // HTTP 3xx redirect (follow directly before doing a GET upgrade)
    if (hopResult.status >= 300 && hopResult.status < 400 && hopResult.location) {
      const nextUrl = resolveCandidateUrl(hopResult.location, currentUrl);
      if (!nextUrl || visited.has(nextUrl) || hop === maxHops) {
        finalStatus = hopResult.status;
        finalHeaders = hopResult.headers;
        break;
      }
      redirectChain.push({
        from: currentUrl,
        to: nextUrl,
        status: hopResult.status,
        type: 'http'
      });
      visited.add(nextUrl);
      currentUrl = nextUrl;
      continue;
    }

    // Upgrade HEAD -> GET when HEAD didn't return body (including 403/404/405/406/2xx) to confirm status & inspect content
    if (hopResult.html === null) {
      try {
        const getResult = await fetchSingleHop(currentUrl, 'GET', timeoutMs, fetchImpl);
        hopResult = getResult;

        if (getResult.status === 404 || getResult.status === 410) {
          return {
            exists: false,
            reachable: false,
            status: getResult.status,
            statusCode: getResult.status,
            probeStatus: `http_${getResult.status}`,
            finalUrl: currentUrl,
            redirectChain
          };
        }

        if (getResult.status >= 300 && getResult.status < 400 && getResult.location) {
          const nextUrl = resolveCandidateUrl(getResult.location, currentUrl);
          if (!nextUrl || visited.has(nextUrl) || hop === maxHops) {
            finalStatus = getResult.status;
            finalHeaders = getResult.headers;
            break;
          }
          redirectChain.push({
            from: currentUrl,
            to: nextUrl,
            status: getResult.status,
            type: 'http'
          });
          visited.add(nextUrl);
          currentUrl = nextUrl;
          continue;
        }
      } catch {
        // Keep HEAD metadata if GET fails
      }
    }

    finalStatus = hopResult.status;
    finalHeaders = hopResult.headers;
    finalHtml = hopResult.html;

    // Inspect HTML for meta refresh or client-side JS redirect
    if (finalHtml && hop < maxHops) {
      const clientRedirect = extractMetaOrJsRedirect(finalHtml, currentUrl);
      if (clientRedirect && !visited.has(clientRedirect.targetUrl)) {
        if (clientRedirect.type === 'js_redirect') hasJsRedirect = true;
        if (clientRedirect.type === 'meta_refresh') hasMetaRefresh = true;

        redirectChain.push({
          from: currentUrl,
          to: clientRedirect.targetUrl,
          status: finalStatus,
          type: clientRedirect.type
        });
        visited.add(clientRedirect.targetUrl);
        currentUrl = clientRedirect.targetUrl;
        continue;
      }
    }

    break;
  }

  if (finalStatus === 404 || finalStatus === 410) {
    return {
      exists: false,
      reachable: false,
      status: finalStatus,
      statusCode: finalStatus,
      probeStatus: `http_${finalStatus}`,
      finalUrl: currentUrl,
      redirectChain
    };
  }

  const isHttpBlocked = typeof finalStatus === 'number' && (finalStatus === 403 || finalStatus === 405 || finalStatus === 429 || finalStatus >= 500);

  return {
    exists: true,
    reachable: !isHttpBlocked,
    status: finalStatus,
    statusCode: typeof finalStatus === 'number' ? finalStatus : null,
    probeStatus: isHttpBlocked ? 'blocked_or_timeout' : 'ok',
    probeReason: isHttpBlocked ? `HTTP ${finalStatus} blocked automated probe` : null,
    finalUrl: currentUrl,
    headers: finalHeaders,
    html: isHttpBlocked ? null : finalHtml,
    redirectChain,
    redirectCount: redirectChain.length,
    hasJsRedirect,
    hasMetaRefresh
  };
}

module.exports = {
  isPrivateOrLoopbackIP,
  checkLocalOrPrivateTarget,
  extractMetaOrJsRedirect,
  preflightResolve,
  BROWSER_USER_AGENT
};
