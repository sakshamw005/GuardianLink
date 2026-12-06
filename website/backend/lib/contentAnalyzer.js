const defaultFetch = require('node-fetch');
const { extractApexDomain } = require('./domainUtils');

const DEFAULT_TIMEOUT_MS = 3000;
const MAX_HTML_LENGTH = 500000;

const URGENCY_CREDENTIAL_PHRASES = [
  'verify your account',
  'confirm your identity',
  'confirm identity',
  'secure your account',
  'suspended account',
  'unusual activity',
  'update payment',
  'click here immediately',
  'legal action',
  'security alert',
  'account locked'
];

function extractTitle(html) {
  const match = html.match(/<title[^>]*>([\s\S]{0,300}?)<\/title>/i);
  return match ? match[1].replace(/\s+/g, ' ').trim() : '';
}

function extractLogoText(html) {
  const alts = [];
  const imgRegex = /<img\b[^>]*>/gi;
  let m;
  while ((m = imgRegex.exec(html)) !== null && alts.length < 15) {
    const tag = m[0];
    if (!/\b(?:class|id|src)=["'][^"']*(?:logo|brand|wordmark|site.?name)[^"']*["']/i.test(tag)) {
      continue;
    }

    const altMatch = tag.match(/\balt=["']([^"']{1,120})["']/i);
    if (altMatch) alts.push(altMatch[1].trim());
  }
  return alts.join(' ');
}

function extractScriptBodies(html) {
  const scripts = [];
  const scriptRegex = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = scriptRegex.exec(html)) !== null && scripts.length < 30) {
    if (m[1]) scripts.push(m[1]);
  }
  return scripts.join('\n');
}

function analyzeHtmlContent(url, rawHtml, options = {}) {
  const html = typeof rawHtml === 'string' ? rawHtml.slice(0, MAX_HTML_LENGTH) : '';
  const lowerHtml = html.toLowerCase();

  let score = 15;
  const maxScore = 15;
  const findings = [];

  const pageTitle = extractTitle(html);
  const logoText = extractLogoText(html);
  const inlineScripts = extractScriptBodies(html);

  // Detect password input and login forms
  const hasPasswordField = /<input[^>]*type=["']?password["']?/i.test(html);
  const hasLoginForm =
    hasPasswordField ||
    /<form\b[^>]*>[\s\S]{0,4000}?(?:\blog\s*in\b|\bsign\s*in\b|\bpassword\b)[\s\S]{0,4000}?<\/form>/i.test(
      html
    );

  if (hasPasswordField || hasLoginForm) {
    // Informational minimal signal only; compound risk is evaluated in heuristicsManager
    score -= 1;
    findings.push('⚠ Login form / password input detected (-1 pt informational)');
  }

  // Credential-harvesting urgency phrases (excluding benign form labels)
  const credentialPhrases = [];
  let phrasePenalty = 0;
  for (const phrase of URGENCY_CREDENTIAL_PHRASES) {
    if (lowerHtml.includes(phrase)) {
      credentialPhrases.push(phrase);
      if (phrasePenalty < 6) {
        phrasePenalty += 2;
        findings.push(`⚠ Suspicious phrase: "${phrase}" (-2 pts)`);
      } else {
        findings.push(`⚠ Suspicious phrase: "${phrase}" (0 pts, cap reached)`);
      }
    }
  }
  score -= phrasePenalty;

  // Detect meta refresh redirect
  const metaRefresh = /<meta[^>]*http-equiv=["']?refresh["']?/i.test(html);
  if (metaRefresh) {
    score -= 3;
    findings.push('⚠ Meta refresh redirect detected (-3 pts)');
  }

  // Only emit JS redirect in Content Analysis when preflight actually followed a JS redirect
  // (never from static <script> window.location mentions when no redirect occurred)
  const preflight = options.preflight;
  const followedJsRedirect = Boolean(
    preflight?.hasJsRedirect &&
      Array.isArray(preflight.redirectChain) &&
      preflight.redirectChain.some(r => r.type === 'js_redirect' || r.type === 'js')
  );
  const jsRedirect = preflight
    ? followedJsRedirect
    : options.checkStaticJsRedirect === true &&
      /(?:window|document|top|self)\.location(?:\.href)?\s*=|location\.(?:replace|assign)\s*\(/i.test(
        inlineScripts
      );
  if (jsRedirect && !preflight) {
    score -= 3;
    findings.push('⚠ JavaScript redirect detected (-3 pts)');
  }

  // Detect genuinely obfuscated JS (not %20 in regular HTML attributes)
  const obfuscatedJs =
    /(?:eval\s*\(\s*(?:atob|unescape)\s*\(|String\.fromCharCode\s*\((?:\s*\d+\s*,){5,}|(?:\\x[0-9a-f]{2}){10,})/i.test(
      inlineScripts
    );
  if (obfuscatedJs) {
    score -= 3;
    findings.push('⚠ Potential obfuscated script detected (-3 pts)');
  }

  // Detect hidden password inputs (do NOT flag CSRF <input type="hidden">)
  const hiddenPasswordField =
    /<input[^>]*type=["']?hidden["'][^>]*(?:password|passwd|pwd)|<input[^>]*(?:password|passwd|pwd)[^>]*type=["']?hidden["']?/i.test(
      html
    );
  if (hiddenPasswordField) {
    score -= 4;
    findings.push('✗ Hidden password-related field detected (-4 pts)');
  }

  // Detect form actions submitting to a different apex domain
  let externalFormAction = false;
  let externalFormHost = null;
  const pageApex = extractApexDomain(url).apexDomain;
  const formRegex = /<form[^>]*action=["']([^"']+)["']/gi;
  let formMatch;
  while ((formMatch = formRegex.exec(html)) !== null) {
    const rawAction = formMatch[1].trim();
    if (!rawAction || rawAction.startsWith('#') || rawAction.startsWith('javascript:')) continue;

    let resolvedActionUrl = null;
    try {
      const baseUrl = /^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(url) ? url : `https://${url}`;
      resolvedActionUrl = new URL(rawAction, baseUrl).href;
    } catch {
      resolvedActionUrl = null;
    }

    if (resolvedActionUrl && /^https?:\/\//i.test(resolvedActionUrl)) {
      const actionInfo = extractApexDomain(resolvedActionUrl);
      if (actionInfo.apexDomain && pageApex && actionInfo.apexDomain !== pageApex) {
        externalFormAction = true;
        externalFormHost = actionInfo.hostname;
        score -= 5;
        findings.push(`✗ External form submission to: ${actionInfo.hostname} (-5 pts)`);
        break;
      }
    }
  }

  if (!externalFormAction) {
    findings.push('✓ No external form action targets detected');
  }
  if (findings.length === 1 && !externalFormAction && score === maxScore) {
    findings.push('✓ No credential-harvesting language or suspicious redirects detected');
  }

  const finalScore = Math.max(0, score);
  let status = 'safe';
  if (finalScore < 6) status = 'danger';
  else if (finalScore < 11) status = 'warning';

  return {
    score: finalScore,
    maxScore,
    status,
    findings,
    hasPasswordField,
    hasLoginForm,
    externalFormAction,
    externalFormHost,
    hiddenPasswordField,
    jsRedirect,
    metaRefresh,
    obfuscatedJs,
    pageTitle,
    logoText,
    credentialPhrases
  };
}

async function analyzeContent(url, options = {}) {
  if (options.preflight) {
    const pf = options.preflight;
    const target = pf.finalUrl || url;
    if (!pf.exists) {
      return {
        error: pf.status || 'Unreachable',
        score: 0,
        maxScore: 15,
        status: 'skipped',
        findings: ['ℹ Page unreachable — content inspection excluded from total score'],
        hasPasswordField: false,
        hasLoginForm: false,
        externalFormAction: false,
        hiddenPasswordField: false,
        jsRedirect: false,
        metaRefresh: false,
        obfuscatedJs: false,
        pageTitle: '',
        logoText: '',
        credentialPhrases: [],
        html: null
      };
    }
    if (pf.reachable === false || pf.probeStatus === 'blocked_or_timeout') {
      return {
        error: pf.probeReason || 'HTTP probe blocked or timed out',
        score: 0,
        maxScore: 15,
        status: 'skipped',
        findings: [
          'ℹ Target blocked or did not respond to HTTP probe — excluded from score calculation'
        ],
        hasPasswordField: false,
        hasLoginForm: false,
        externalFormAction: false,
        hiddenPasswordField: false,
        jsRedirect: false,
        metaRefresh: false,
        obfuscatedJs: false,
        pageTitle: '',
        logoText: '',
        credentialPhrases: [],
        html: null
      };
    }
    if (typeof pf.status === 'number' && pf.status >= 400) {
      return {
        error: `HTTP ${pf.status}`,
        score: 0,
        maxScore: 15,
        status: 'skipped',
        findings: [`ℹ Page returned HTTP ${pf.status} — content inspection skipped`],
        hasPasswordField: false,
        hasLoginForm: false,
        externalFormAction: false,
        hiddenPasswordField: false,
        jsRedirect: false,
        metaRefresh: false,
        obfuscatedJs: false,
        pageTitle: '',
        logoText: '',
        credentialPhrases: [],
        html: null
      };
    }
    if (typeof pf.html === 'string' && pf.html.length > 0) {
      const analyzed = analyzeHtmlContent(target, pf.html, { preflight: pf });
      return { ...analyzed, html: pf.html };
    }
  }

  const fetchImpl = options.fetchImpl || defaultFetch;
  const timeoutMs = Number.isFinite(options.timeoutMs) ? options.timeoutMs : DEFAULT_TIMEOUT_MS;
  const targetUrl = /^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(url) ? url : `https://${url}`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetchImpl(targetUrl, {
      signal: controller.signal,
      redirect: 'follow',
      headers: {
        'User-Agent':
          'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
        Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
      }
    });

    const html = await response.text();
    if (!response.ok) {
      return {
        error: `HTTP ${response.status}`,
        score: 0,
        maxScore: 15,
        status: 'skipped',
        findings: [`ℹ Page returned HTTP ${response.status} — content inspection skipped`],
        hasPasswordField: false,
        hasLoginForm: false,
        externalFormAction: false,
        hiddenPasswordField: false,
        jsRedirect: false,
        metaRefresh: false,
        obfuscatedJs: false,
        pageTitle: '',
        logoText: '',
        credentialPhrases: [],
        html: null
      };
    }
    const analyzed = analyzeHtmlContent(targetUrl, html);
    return { ...analyzed, html };
  } catch (error) {
    const reason =
      error && (error.name === 'AbortError' || error.name === 'TimeoutError')
        ? 'Content fetch timeout'
        : error?.message || 'Content fetch failed';
    return {
      error: reason,
      score: 0,
      maxScore: 15,
      status: 'skipped',
      findings: [`ℹ ${reason} — content inspection excluded from total score`],
      hasPasswordField: false,
      hasLoginForm: false,
      externalFormAction: false,
      hiddenPasswordField: false,
      jsRedirect: false,
      metaRefresh: false,
      obfuscatedJs: false,
      pageTitle: '',
      logoText: '',
      credentialPhrases: []
    };
  } finally {
    clearTimeout(timer);
  }
}

module.exports = { analyzeContent, analyzeHtmlContent };
