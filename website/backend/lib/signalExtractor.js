const { extractApexDomain, detectBrandSignals } = require('./domainUtils');

const URL_PHISHING_KEYWORDS = [
  'verify',
  'secure',
  'update',
  'confirm',
  'suspend',
  'banking',
  'wallet',
  'unlock',
  'recovery'
];

function computeDomainAgeDays(context) {
  if (typeof context.domain_age_days === 'number' && Number.isFinite(context.domain_age_days)) {
    return context.domain_age_days >= 0 ? Math.floor(context.domain_age_days) : null;
  }

  if (typeof context.rdap?.ageInDays === 'number' && Number.isFinite(context.rdap.ageInDays)) {
    return context.rdap.ageInDays >= 0 ? Math.floor(context.rdap.ageInDays) : null;
  }

  const rawDate = context.rdap?.registeredDate || context.whois?.createdDate || null;
  if (!rawDate) return null;

  const parsed = new Date(rawDate);
  if (Number.isNaN(parsed.getTime())) return null;

  const diffDays = Math.floor((Date.now() - parsed.getTime()) / 86400000);
  return diffDays >= 0 ? diffDays : null;
}

function extractSignals(url, context = {}) {
  const safeUrl = typeof url === 'string' ? url : '';
  const normalizedUrl = /^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(safeUrl)
    ? safeUrl
    : `https://${safeUrl}`;

  let urlObj = null;
  try {
    urlObj = new URL(normalizedUrl);
  } catch {
    urlObj = null;
  }

  const domainInfo = extractApexDomain(safeUrl);
  const hostname = domainInfo.hostname || urlObj?.hostname || '';
  const isIp =
    domainInfo.isIp ||
    /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname) ||
    /^\[[0-9a-f:]+\]$/.test(hostname);

  const contentFindings = Array.isArray(context.content?.findings)
    ? context.content.findings
    : [];

  const domainAgeDays = computeDomainAgeDays(context);

  const passwordField = Boolean(
    context.password_field ??
      context.content?.hasPasswordField ??
      contentFindings.some(f => /password input|password field/i.test(f))
  );

  const loginFormDetected = Boolean(
    context.login_form_detected ??
      context.content?.hasLoginForm ??
      (passwordField || contentFindings.some(f => /login form|sign in form/i.test(f)))
  );

  const loginOrPassword = loginFormDetected || passwordField;

  const externalFormAction = Boolean(
    context.external_form_action ??
      context.content?.externalFormAction ??
      contentFindings.some(f => /External form submission/i.test(f))
  );

  const hiddenInputs = Boolean(
    context.hidden_inputs ??
      context.content?.hiddenPasswordField ??
      contentFindings.some(f => /Hidden password/i.test(f))
  );

  const jsRedirect = Boolean(
    context.js_redirect ??
      context.content?.jsRedirect ??
      contentFindings.some(f => /JavaScript redirect/i.test(f))
  );

  const metaRefresh = Boolean(
    context.meta_refresh ??
      context.content?.metaRefresh ??
      contentFindings.some(f => /Meta refresh/i.test(f))
  );

  const brandSignals = detectBrandSignals(domainInfo, {
    pageTitle: context.content?.pageTitle || context.pageTitle || '',
    logoText: context.content?.logoText || context.logoText || '',
    brandMentions: context.content?.brandMentions || context.brandMentions || [],
    hasLoginOrPassword: loginOrPassword
  });

  const lowerUrl = safeUrl.toLowerCase();
  const matchedUrlKeywords = URL_PHISHING_KEYWORDS.filter(kw => lowerUrl.includes(kw));

  const urlContainsAt = safeUrl.includes('@');
  const suspiciousUrlPattern = Boolean(
    isIp ||
      domainInfo.subdomainCount > 3 ||
      brandSignals.homoglyph_domain ||
      brandSignals.brand_typosquat ||
      brandSignals.brand_hyphenated ||
      urlContainsAt
  );

  const signals = {
    /* ======================
       URL
       ====================== */
    url_length: safeUrl.length,
    url_encoded: safeUrl.includes('%'),
    url_contains_at: urlContainsAt,
    url_uses_ip: isIp,
    url_keywords: matchedUrlKeywords.join(' '),
    url_phishing_keyword_count: matchedUrlKeywords.length,

    /* ======================
       Domain
       ====================== */
    hostname,
    apex_domain: domainInfo.apexDomain,
    tld: domainInfo.publicSuffix || hostname.split('.').pop() || '',
    subdomain_count: domainInfo.subdomainCount,
    domain_age_days: domainAgeDays,

    /* ======================
       Brand / Impersonation
       ====================== */
    brand_match: Boolean(context.brand_match ?? brandSignals.brand_match),
    brand_hyphenated: Boolean(context.brand_hyphenated ?? brandSignals.brand_hyphenated),
    brand_typosquat: Boolean(context.brand_typosquat ?? brandSignals.brand_typosquat),
    brand_login_mismatch: Boolean(
      context.brand_login_mismatch ?? brandSignals.brand_login_mismatch
    ),
    homoglyph_domain: Boolean(context.homoglyph_domain ?? brandSignals.homoglyph_domain),
    suspicious_url_pattern: suspiciousUrlPattern,

    /* ======================
       SSL
       ====================== */
    https: urlObj ? urlObj.protocol === 'https:' : safeUrl.toLowerCase().startsWith('https://'),
    ssl_self_signed: Boolean(
      context.ssl?.issuer?.toLowerCase()?.includes('self')
    ),

    /* ======================
       Content / Behavior
       ====================== */
    login_form_detected: loginFormDetected,
    password_field: passwordField,
    login_or_password: loginOrPassword,
    external_form_action: externalFormAction,
    hidden_inputs: hiddenInputs,
    js_redirect: jsRedirect,
    meta_refresh: metaRefresh,
    auto_download: Boolean(
      context.auto_download ??
        contentFindings.some(f => /automatic download/i.test(f))
    ),
    content_keywords: (
      context.content?.credentialPhrases ||
      contentFindings.filter(f => /Suspicious phrase|Credential/i.test(f))
    )
      .join(' ')
      .toLowerCase(),

    /* ======================
       Redirects
       ====================== */
    redirect_count: context.redirects?.redirectCount ?? context.redirect_count ?? 0,
    redirect_to_ip: Boolean(context.redirect_to_ip),
    redirect_via_shortener: Boolean(context.redirect_via_shortener),
    redirect_cross_tld: Boolean(context.redirect_cross_tld),

    /* ======================
       Network / Geo
       ====================== */
    asn_abuse_score:
      context.abuseIPDB?.abuseConfidenceScore ?? context.asn_abuse_score ?? null,
    asn_bulletproof: Boolean(context.asn_bulletproof),
    country:
      context.abuseIPDB?.countryCode?.toLowerCase() ??
      context.country?.toLowerCase() ??
      null
  };

  return signals;
}

module.exports = { extractSignals };
