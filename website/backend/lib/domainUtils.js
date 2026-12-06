const { parse } = require('tldts');

/**
 * Well-known brands mapped to their legitimate official apex domains.
 * Prevents false-positive brand impersonation alerts on official properties.
 */
const BRAND_OFFICIAL_DOMAINS = {
  paypal: ['paypal.com', 'paypalobjects.com'],
  apple: ['apple.com', 'icloud.com', 'mzstatic.com'],
  google: ['google.com', 'googleapis.com', 'googleusercontent.com', 'gstatic.com', 'youtube.com', 'gmail.com', 'withgoogle.com'],
  amazon: ['amazon.com', 'amazon.co.uk', 'amazon.in', 'amazon.de', 'aws.amazon.com', 'amazonaws.com', 'a2z.com'],
  microsoft: ['microsoft.com', 'microsoftonline.com', 'live.com', 'outlook.com', 'office.com', 'office365.com', 'azure.com', 'windows.com', 'msn.com', 'skype.com'],
  facebook: ['facebook.com', 'fb.com', 'fbcdn.net', 'meta.com'],
  instagram: ['instagram.com', 'cdninstagram.com'],
  twitter: ['twitter.com', 'x.com', 'twimg.com'],
  netflix: ['netflix.com', 'nflxso.net'],
  linkedin: ['linkedin.com', 'licdn.com'],
  dropbox: ['dropbox.com', 'dropboxusercontent.com'],
  github: ['github.com', 'githubusercontent.com', 'github.io', 'githubassets.com'],
  yahoo: ['yahoo.com', 'ymail.com'],
  ebay: ['ebay.com', 'ebayimg.com'],
  chase: ['chase.com', 'jpmorganchase.com'],
  citibank: ['citibank.com', 'citi.com'],
  wellsfargo: ['wellsfargo.com'],
  bankofamerica: ['bankofamerica.com'],
  hsbc: ['hsbc.com', 'hsbc.co.uk'],
  barclays: ['barclays.co.uk', 'barclays.com'],
  steam: ['steampowered.com', 'steamcommunity.com'],
  roblox: ['roblox.com'],
  discord: ['discord.com', 'discord.gg', 'discordapp.com'],
  whatsapp: ['whatsapp.com', 'whatsapp.net', 'wa.me'],
  tiktok: ['tiktok.com', 'tiktokcdn.com'],
  snapchat: ['snapchat.com'],
  coinbase: ['coinbase.com'],
  binance: ['binance.com', 'binance.us'],
  robinhood: ['robinhood.com'],
  hdfc: ['hdfcbank.com', 'hdfc.com'],
  icici: ['icicibank.com', 'icici.com'],
  paytm: ['paytm.com', 'paytmbank.com'],
  irctc: ['irctc.co.in']
};

const TRACKED_BRANDS = Object.keys(BRAND_OFFICIAL_DOMAINS);

/**
 * Extract the registrable apex domain and PSL metadata from a URL or hostname.
 * Uses the Public Suffix List via tldts.
 */
function extractApexDomain(inputUrl) {
  if (!inputUrl || typeof inputUrl !== 'string') {
    return {
      hostname: '',
      apexDomain: null,
      domainWithoutSuffix: null,
      publicSuffix: null,
      subdomain: '',
      subdomainCount: 0,
      isIp: false,
      isValid: false
    };
  }

  const trimmed = inputUrl.trim();
  let hostnameInput = trimmed;

  try {
    const parsedUrl = new URL(
      /^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`
    );
    hostnameInput = parsedUrl.hostname.toLowerCase();
  } catch {
    hostnameInput = trimmed.split('/')[0].split(':')[0].toLowerCase();
  }

  const psl = parse(hostnameInput);
  const hostname = (psl.hostname || hostnameInput || '').toLowerCase();
  const isIp = Boolean(psl.isIp);
  const apexDomain = psl.domain ? psl.domain.toLowerCase() : null;
  const subdomain = psl.subdomain ? psl.subdomain.toLowerCase() : '';
  const subdomainParts = subdomain ? subdomain.split('.').filter(Boolean) : [];

  return {
    hostname,
    apexDomain,
    domainWithoutSuffix: psl.domainWithoutSuffix ? psl.domainWithoutSuffix.toLowerCase() : null,
    publicSuffix: psl.publicSuffix ? psl.publicSuffix.toLowerCase() : null,
    subdomain,
    subdomainCount: subdomainParts.length,
    isIp,
    isValid: Boolean(hostname && (apexDomain || isIp))
  };
}

function normalizeHomoglyphs(str) {
  return str
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  if (Math.abs(m - n) > 2) return 99;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }
  return dp[m][n];
}

function isOfficialDomainForBrand(apexDomain, brand) {
  if (!apexDomain) return false;
  const officialList = BRAND_OFFICIAL_DOMAINS[brand] || [];
  return officialList.some(
    official => apexDomain === official || apexDomain.endsWith(`.${official}`)
  );
}

function hasWordMatch(text, brand) {
  if (!text) return false;
  const re = new RegExp(`\\b${brand}\\b`, 'i');
  return re.test(text);
}

/**
 * Detect brand impersonation, hyphenation, typosquatting, and homoglyphs.
 */
function detectBrandSignals(domainInfo, contentInfo = {}) {
  const { hostname, apexDomain, domainWithoutSuffix, subdomain } = domainInfo;
  const pageTitle = (contentInfo.pageTitle || '').toLowerCase();
  const logoText = (contentInfo.logoText || '').toLowerCase();
  const explicitBrandMentions = Array.isArray(contentInfo.brandMentions)
    ? contentInfo.brandMentions.map(b => String(b).toLowerCase())
    : [];
  const hasLoginOrPassword = Boolean(contentInfo.hasLoginOrPassword);

  const homoglyphDomain =
    Boolean(hostname) && (hostname.includes('xn--') || /[^\x00-\x7f]/.test(hostname));

  let brandMatch = false;
  let brandHyphenated = false;
  let brandTyposquat = false;
  let brandLoginMismatch = false;
  let matchedBrand = null;

  const domainTokens = [
    ...(domainWithoutSuffix ? domainWithoutSuffix.split('-') : []),
    ...(subdomain ? subdomain.split(/[.-]/) : [])
  ].filter(Boolean);

  for (const brand of TRACKED_BRANDS) {
    if (isOfficialDomainForBrand(apexDomain, brand)) {
      continue;
    }

    // 1. Hyphenated brand in apex domain (e.g., paypal-verify.com, login-github.xyz)
    if (
      domainWithoutSuffix &&
      (domainWithoutSuffix.includes(`${brand}-`) || domainWithoutSuffix.includes(`-${brand}`))
    ) {
      brandHyphenated = true;
      brandMatch = true;
      matchedBrand = matchedBrand || brand;
    }

    // 2. Brand appears in subdomain (e.g., paypal.login.evil.com) or non-official apex
    if (
      (subdomain && subdomain.includes(brand)) ||
      (domainWithoutSuffix && domainWithoutSuffix.includes(brand) && domainWithoutSuffix !== brand)
    ) {
      brandMatch = true;
      matchedBrand = matchedBrand || brand;
    }

    // 3. Typosquatting in domain label or subdomain token (e.g., paypa1, g00gle, githuh)
    for (const token of domainTokens) {
      if (token.length < 4) continue;
      const normalized = normalizeHomoglyphs(token);
      if (normalized === brand && token !== brand) {
        brandTyposquat = true;
        brandMatch = true;
        matchedBrand = matchedBrand || brand;
      } else if (brand.length >= 5 && token !== brand && levenshtein(token, brand) === 1) {
        brandTyposquat = true;
        brandMatch = true;
        matchedBrand = matchedBrand || brand;
      }
    }

    // 4. Page title / logo mentions a brand that does not match apexDomain
    const mentionedInPage =
      explicitBrandMentions.includes(brand) ||
      hasWordMatch(pageTitle, brand) ||
      hasWordMatch(logoText, brand);

    if (mentionedInPage && hasLoginOrPassword) {
      brandMatch = true;
      brandLoginMismatch = true;
      matchedBrand = matchedBrand || brand;
    }
  }

  if ((brandMatch || brandTyposquat || brandHyphenated) && hasLoginOrPassword) {
    brandLoginMismatch = true;
  }

  return {
    brand_match: brandMatch,
    brand_hyphenated: brandHyphenated,
    brand_typosquat: brandTyposquat,
    brand_login_mismatch: brandLoginMismatch,
    homoglyph_domain: homoglyphDomain,
    matched_brand: matchedBrand
  };
}

module.exports = {
  BRAND_OFFICIAL_DOMAINS,
  TRACKED_BRANDS,
  extractApexDomain,
  detectBrandSignals,
  isOfficialDomainForBrand
};
