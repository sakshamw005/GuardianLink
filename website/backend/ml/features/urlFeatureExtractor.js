const TOP_BRANDS = [
  'paypal', 'apple', 'google', 'amazon', 'microsoft', 'facebook',
  'instagram', 'twitter', 'netflix', 'linkedin', 'dropbox', 'github',
  'yahoo', 'ebay', 'chase', 'citibank', 'wellsfargo', 'bankofamerica',
  'hsbc', 'barclays', 'steam', 'roblox', 'discord', 'whatsapp',
  'tiktok', 'snapchat', 'coinbase', 'binance', 'robinhood', 'sbi',
  'hdfc', 'icici', 'axis', 'paytm', 'upi', 'irctc'  // Indian brands
];

const SUSPICIOUS_TLDS = new Set([
  'tk', 'ml', 'ga', 'cf', 'gq',   // Free Freenom TLDs
  'pw', 'cc', 'ws', 'biz', 'info', // Historically abused
  'xyz', 'top', 'club', 'online', 'site', 'click',
  'link', 'live', 'stream', 'download'
]);

const TRUSTED_TLDS = new Set([
  'gov', 'edu', 'mil', 'int'
]);

const PHISHING_WORDS = new Set([
  'login', 'signin', 'secure', 'account', 'update', 'verify',
  'confirm', 'banking', 'payment', 'credential', 'authenticate',
  'wallet', 'recovery', 'support', 'helpdesk', 'unlock', 'suspend',
  'alert', 'notice', 'urgent', 'limited', 'free', 'winner',
  'prize', 'congratulations', 'claim', 'bonus', 'reward'
]);

function extractFeatures(rawUrl) {
  const features = {};
  
  // ─── Parse URL ─────────────────────────────────────────────
  let parsedUrl;
  try {
    parsedUrl = new URL(rawUrl.startsWith('http') ? rawUrl : `https://${rawUrl}`);
  } catch {
    // Return worst-case features for unparseable URLs
    return getDefaultFeatures();
  }
  
  const fullUrl = rawUrl;
  const hostname = parsedUrl.hostname.toLowerCase();
  const path = parsedUrl.pathname;
  const query = parsedUrl.search;
  const tld = hostname.split('.').pop();
  const domain = extractBaseDomain(hostname);
  const subdomain = extractSubdomain(hostname);

  // ─── URL Length Features ───────────────────────────────────
  features.url_length = fullUrl.length;
  features.hostname_length = hostname.length;
  features.path_length = path.length;
  features.query_length = query.length;
  features.num_query_params = query ? query.slice(1).split('&').length : 0;
  
  // ─── Character Composition ─────────────────────────────────
  features.num_dots = (hostname.match(/\./g) || []).length;
  features.num_hyphens = (hostname.match(/-/g) || []).length;
  features.num_underscores = (fullUrl.match(/_/g) || []).length;
  features.num_slashes = (fullUrl.match(/\//g) || []).length;
  features.num_at_signs = (fullUrl.match(/@/g) || []).length;
  features.num_question_marks = (fullUrl.match(/\?/g) || []).length;
  features.num_equals = (fullUrl.match(/=/g) || []).length;
  features.num_percent = (fullUrl.match(/%/g) || []).length;  // URL encoding
  features.num_digits_in_hostname = (hostname.match(/\d/g) || []).length;
  features.ratio_digits_hostname = features.num_digits_in_hostname / (hostname.length || 1);
  
  // ─── Subdomain Analysis ────────────────────────────────────
  features.subdomain_count = subdomain ? subdomain.split('.').length : 0;
  features.subdomain_length = subdomain ? subdomain.length : 0;
  features.has_www = hostname.startsWith('www.') ? 1 : 0;
  // Deeply nested subdomains are suspicious
  features.excessive_subdomains = features.subdomain_count > 3 ? 1 : 0;
  
  // ─── TLD Features ──────────────────────────────────────────
  features.is_suspicious_tld = SUSPICIOUS_TLDS.has(tld) ? 1 : 0;
  features.is_trusted_tld = TRUSTED_TLDS.has(tld) ? 1 : 0;
  features.tld_length = tld.length;
  
  // ─── Protocol ──────────────────────────────────────────────
  features.uses_https = parsedUrl.protocol === 'https:' ? 1 : 0;
  features.has_port = parsedUrl.port ? 1 : 0;
  features.port_number = parseInt(parsedUrl.port) || 0;
  // Non-standard ports on common sites are suspicious
  features.non_standard_port = (parsedUrl.port && ![80, 443, 8080, 8443].includes(parseInt(parsedUrl.port))) ? 1 : 0;
  
  // ─── IP Address as Hostname ────────────────────────────────
  features.ip_in_hostname = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname) ? 1 : 0;
  features.ip_in_url = /(?:\d{1,3}\.){3}\d{1,3}/.test(fullUrl) ? 1 : 0;
  
  // ─── Brand Impersonation ───────────────────────────────────
  const brandMatches = TOP_BRANDS.filter(brand => hostname.includes(brand));
  features.brand_in_hostname = brandMatches.length > 0 ? 1 : 0;
  features.brand_count_hostname = brandMatches.length;
  // Brand appears in subdomain but not as the registered domain
  features.brand_in_subdomain_not_domain = (
    brandMatches.length > 0 &&
    !brandMatches.some(b => domain.includes(b))
  ) ? 1 : 0;
  
  // ─── Phishing Vocabulary ───────────────────────────────────
  const urlLower = fullUrl.toLowerCase();
  const phishWordMatches = [...PHISHING_WORDS].filter(w => urlLower.includes(w));
  features.phishing_word_count = phishWordMatches.length;
  features.has_phishing_words = phishWordMatches.length > 0 ? 1 : 0;
  features.login_in_url = urlLower.includes('login') || urlLower.includes('signin') ? 1 : 0;
  features.secure_in_url = urlLower.includes('secure') ? 1 : 0;
  features.account_in_url = urlLower.includes('account') ? 1 : 0;
  
  // ─── Entropy (randomness of domain) ────────────────────────
  features.domain_entropy = shannonEntropy(domain);
  features.hostname_entropy = shannonEntropy(hostname.replace(/\./g, ''));
  // Very high entropy = likely DGA (domain generation algorithm) malware
  features.high_entropy_domain = features.domain_entropy > 3.8 ? 1 : 0;
  
  // ─── Punycode / Homograph ──────────────────────────────────
  features.has_punycode = hostname.includes('xn--') ? 1 : 0;
  
  // ─── URL Shorteners ────────────────────────────────────────
  const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly'];
  features.is_shortened_url = SHORTENERS.some(s => hostname.includes(s)) ? 1 : 0;
  
  // ─── Path Suspicious Patterns ──────────────────────────────
  features.has_double_slash_in_path = path.includes('//') ? 1 : 0;
  features.path_has_exe = /\.(exe|bat|cmd|scr|vbs|ps1|jar|dmg|pkg)$/i.test(path) ? 1 : 0;
  features.path_has_php = path.endsWith('.php') ? 1 : 0;
  features.path_depth = path.split('/').filter(Boolean).length;
  
  // ─── Obfuscation ───────────────────────────────────────────
  features.has_url_encoding = /%[0-9a-f]{2}/i.test(fullUrl) ? 1 : 0;
  features.encoding_count = (fullUrl.match(/%[0-9a-f]{2}/gi) || []).length;
  
  return features;
}

function shannonEntropy(str) {
  if (!str || str.length === 0) return 0;
  const freq = {};
  for (const c of str) freq[c] = (freq[c] || 0) + 1;
  let entropy = 0;
  for (const count of Object.values(freq)) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return parseFloat(entropy.toFixed(4));
}

function extractBaseDomain(hostname) {
  const parts = hostname.split('.');
  if (parts.length >= 2) {
    return parts.slice(-2).join('.');
  }
  return hostname;
}

function extractSubdomain(hostname) {
  const parts = hostname.split('.');
  if (parts.length > 2) {
    return parts.slice(0, -2).join('.');
  }
  return '';
}

function getDefaultFeatures() {
  // Return zeroed features for unparseable URLs
  const f = {};
  for (const key of getFeatureNames()) f[key] = 0;
  return f;
}

function getFeatureNames() {
  return Object.keys(extractFeatures('https://example.com'));
}

function featuresToArray(featuresObj) {
  return getFeatureNames().map(k => featuresObj[k] ?? 0);
}

module.exports = { extractFeatures, featuresToArray, getFeatureNames };
