const zlib = require('zlib');
const { extractApexDomain } = require('../../lib/domainUtils');

const LEXICAL_FEATURE_NAMES = [
  'LengthOfURL',
  'DomainLength',
  'IsDomainIP',
  'TLDLength',
  'LetterCntInURL',
  'URLLetterRatio',
  'DigitCntInURL',
  'URLDigitRatio',
  'EqualCharCnt',
  'QuesMarkCnt',
  'AmpCharCnt',
  'OtherSpclCharCnt',
  'URLOtherSpclCharRatio',
  'NumberOfSubdomains',
  'NumberOfDots',
  'HavingPath',
  'PathLength',
  'HavingQuery',
  'HavingFragment',
  'HavingAnchor',
  'ShannonEntropy',
  'FractalDimension',
  'KolmogorovComplexity',
  'HexPattern',
  'Base64Pattern',
  'LikelinessIndex'
];

const CONTENT_FEATURE_NAMES = [
  'HasSSL',
  'LineOfCode',
  'LongestLineLength',
  'HasTitle',
  'HasFavicon',
  'HasRobots',
  'IsResponsive',
  'IsURLRedirect',
  'IsSelfRedirect',
  'HasDescription',
  'HasPopup',
  'HasIFrame',
  'IsFormSubmit',
  'HasSocialNet',
  'HasSubmitButton',
  'HasHiddenFields',
  'HasPasswordField',
  'HasBanking',
  'HasPayment',
  'HasCrypto',
  'HasCopyright',
  'CntImages',
  'CntFilesCSS',
  'CntFilesJS',
  'CntSelfHRef',
  'CntEmptyRef',
  'CntExternalRef',
  'CntPopup',
  'CntIFrame',
  'IsUnreachable'
];

const HYBRID_FEATURE_NAMES = [...LEXICAL_FEATURE_NAMES, ...CONTENT_FEATURE_NAMES];

function shannonEntropy(str) {
  if (!str) return 0;
  const counts = {};
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    counts[ch] = (counts[ch] || 0) + 1;
  }
  let ent = 0;
  const len = str.length;
  for (const c of Object.values(counts)) {
    const p = c / len;
    ent -= p * Math.log2(p);
  }
  return ent;
}

function normalizeUrlWithoutWww(rawUrl) {
  const urlStr = typeof rawUrl === 'string' ? rawUrl.trim() : '';
  const withScheme = /^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(urlStr)
    ? urlStr
    : `https://${urlStr}`;
  try {
    const u = new URL(withScheme);
    if (u.hostname.toLowerCase().startsWith('www.')) {
      u.hostname = u.hostname.slice(4);
    }
    return { parsed: u, urlStr: u.href };
  } catch {
    return { parsed: null, urlStr };
  }
}

function extractLexicalFeatures(rawUrl) {
  const { parsed, urlStr } = normalizeUrlWithoutWww(rawUrl);

  const hostname = (parsed?.hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  const pathname = parsed?.pathname || '';
  const search = parsed?.search || '';
  const hash = parsed?.hash || '';

  const isIp =
    /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname) ||
    (hostname.includes(':') && /^[0-9a-f:]+$/i.test(hostname))
      ? 1
      : 0;

  const hostParts = hostname.split('.').filter(Boolean);
  const tldLength = isIp || hostParts.length < 2 ? 0 : hostParts[hostParts.length - 1].length;
  const numSubdomains = isIp ? 0 : Math.max(0, hostParts.length - 2);

  const lengthOfUrl = urlStr.length;
  const letterCnt = (urlStr.match(/[a-zA-Z]/g) || []).length;
  const digitCnt = (urlStr.match(/[0-9]/g) || []).length;
  const equalCnt = (urlStr.match(/=/g) || []).length;
  const quesCnt = (urlStr.match(/\?/g) || []).length;
  const ampCnt = (urlStr.match(/&/g) || []).length;
  const otherSpclCnt = Math.max(
    0,
    lengthOfUrl - letterCnt - digitCnt - equalCnt - quesCnt - ampCnt
  );
  const numDots = (urlStr.match(/\./g) || []).length;

  const safeLen = Math.max(1, lengthOfUrl);
  const uniqueChars = new Set(urlStr).size;
  const fractalDim =
    lengthOfUrl > 1 ? Math.log2(Math.max(1, uniqueChars)) / Math.log2(lengthOfUrl) : 0;

  const compressedLen = urlStr ? zlib.deflateSync(Buffer.from(urlStr, 'utf8')).length : 0;
  const kolmogorov = compressedLen / safeLen;

  const hexMatches = urlStr.match(/(?:%[0-9a-fA-F]{2}|0x[0-9a-fA-F]+|[0-9a-fA-F]{16,})/g) || [];
  const pathAndQuery = `${pathname}${search}${hash}`;
  const b64Matches = pathAndQuery.match(/[A-Za-z0-9+/]{16,}={0,2}/g) || [];

  const domainLetters = (hostname.match(/[a-zA-Z]/g) || []).length;
  const urlDigitRatio = digitCnt / safeLen;
  const likeliness =
    (domainLetters / Math.max(1, hostname.length)) * (1 - urlDigitRatio);

  return {
    LengthOfURL: lengthOfUrl,
    DomainLength: hostname.length,
    IsDomainIP: isIp,
    TLDLength: tldLength,
    LetterCntInURL: letterCnt,
    URLLetterRatio: letterCnt / safeLen,
    DigitCntInURL: digitCnt,
    URLDigitRatio: urlDigitRatio,
    EqualCharCnt: equalCnt,
    QuesMarkCnt: quesCnt,
    AmpCharCnt: ampCnt,
    OtherSpclCharCnt: otherSpclCnt,
    URLOtherSpclCharRatio: otherSpclCnt / safeLen,
    NumberOfSubdomains: numSubdomains,
    NumberOfDots: numDots,
    HavingPath: pathname && pathname !== '/' ? 1 : 0,
    PathLength: pathname.length,
    HavingQuery: search.length > 1 ? 1 : 0,
    HavingFragment: hash.length > 1 ? 1 : 0,
    HavingAnchor: urlStr.includes('#') ? 1 : 0,
    ShannonEntropy: shannonEntropy(urlStr),
    FractalDimension: fractalDim,
    KolmogorovComplexity: kolmogorov,
    HexPattern: hexMatches.length,
    Base64Pattern: b64Matches.length,
    LikelinessIndex: likeliness
  };
}

function extractContentFeatures(html, finalUrl) {
  const safeHtml = typeof html === 'string' ? html.slice(0, 500000) : '';
  const lines = safeHtml.split('\n');
  let longestLineLength = 0;
  for (const line of lines) {
    if (line.length > longestLineLength) longestLineLength = line.length;
  }

  const pageApex = extractApexDomain(finalUrl || '').apexDomain;
  const hasSSL = typeof finalUrl === 'string' && finalUrl.toLowerCase().startsWith('https://') ? 1 : 0;

  const hasTitle = /<title[^>]*>[^<]+<\/title>/i.test(safeHtml) ? 1 : 0;
  const hasFavicon = /<link[^>]*rel=["'][^"']*icon[^"']*["']/i.test(safeHtml) ? 1 : 0;
  const hasRobots = /<meta[^>]*name=["']?robots["']?/i.test(safeHtml) ? 1 : 0;
  const isResponsive = /<meta[^>]*name=["']?viewport["']?/i.test(safeHtml) ? 1 : 0;
  const hasDescription = /<meta[^>]*name=["']?description["']?/i.test(safeHtml) ? 1 : 0;

  const popupMatches = safeHtml.match(/window\.open\s*\(/gi) || [];
  const iframeMatches = safeHtml.match(/<iframe\b/gi) || [];
  const imgMatches = safeHtml.match(/<img\b/gi) || [];
  const cssMatches = safeHtml.match(/<link[^>]*rel=["'][^"']*stylesheet[^"']*["']/gi) || [];
  const jsMatches = safeHtml.match(/<script[^>]*src=/gi) || [];

  const isUrlRedirect =
    /<meta[^>]*http-equiv=["']?refresh["']?/i.test(safeHtml) ||
    /(?:window|document|top|self)\.location(?:\.href)?\s*=|location\.(?:replace|assign)\s*\(/i.test(safeHtml)
      ? 1
      : 0;

  // Check form submission target
  let isFormSubmitExternal = 0;
  const formRegex = /<form[^>]*action=["']([^"']+)["']/gi;
  let fm;
  while ((fm = formRegex.exec(safeHtml)) !== null) {
    const action = fm[1].trim();
    if (/^https?:\/\//i.test(action)) {
      const actionApex = extractApexDomain(action).apexDomain;
      if (actionApex && pageApex && actionApex !== pageApex) {
        isFormSubmitExternal = 1;
        break;
      }
    }
  }

  // Count hrefs
  let cntSelfHRef = 0;
  let cntEmptyRef = 0;
  let cntExternalRef = 0;
  const hrefRegex = /<a[^>]*href=["']([^"']*)["']/gi;
  let hm;
  let hrefTotal = 0;
  while ((hm = hrefRegex.exec(safeHtml)) !== null && hrefTotal < 1000) {
    hrefTotal++;
    const href = hm[1].trim();
    if (!href || href === '#' || /^javascript:/i.test(href)) {
      cntEmptyRef++;
    } else if (/^https?:\/\//i.test(href)) {
      const refApex = extractApexDomain(href).apexDomain;
      if (refApex && pageApex && refApex === pageApex) {
        cntSelfHRef++;
      } else {
        cntExternalRef++;
      }
    } else {
      cntSelfHRef++;
    }
  }

  const hasSocialNet =
    /(?:facebook\.com|twitter\.com|x\.com|linkedin\.com|instagram\.com|youtube\.com)/i.test(safeHtml)
      ? 1
      : 0;
  const hasSubmitButton =
    /<(?:button|input)[^>]*type=["']?submit["']?/i.test(safeHtml) ? 1 : 0;
  const hasHiddenFields = /<input[^>]*type=["']?hidden["']?/i.test(safeHtml) ? 1 : 0;
  const hasPasswordField = /<input[^>]*type=["']?password["']?/i.test(safeHtml) ? 1 : 0;
  const hasBanking = /\bbank(?:ing)?\b/i.test(safeHtml) ? 1 : 0;
  const hasPayment = /\b(?:payment|billing|credit\s*card|checkout)\b/i.test(safeHtml) ? 1 : 0;
  const hasCrypto = /\b(?:crypto|bitcoin|ethereum|wallet|metamask|usdt)\b/i.test(safeHtml) ? 1 : 0;
  const hasCopyright = /(?:©|&copy;|\bcopyright\b)/i.test(safeHtml) ? 1 : 0;

  return {
    HasSSL: hasSSL,
    LineOfCode: lines.length,
    LongestLineLength: longestLineLength,
    HasTitle: hasTitle,
    HasFavicon: hasFavicon,
    HasRobots: hasRobots,
    IsResponsive: isResponsive,
    IsURLRedirect: isUrlRedirect,
    IsSelfRedirect: 0,
    HasDescription: hasDescription,
    HasPopup: popupMatches.length > 0 ? 1 : 0,
    HasIFrame: iframeMatches.length > 0 ? 1 : 0,
    IsFormSubmit: isFormSubmitExternal,
    HasSocialNet: hasSocialNet,
    HasSubmitButton: hasSubmitButton,
    HasHiddenFields: hasHiddenFields,
    HasPasswordField: hasPasswordField,
    HasBanking: hasBanking,
    HasPayment: hasPayment,
    HasCrypto: hasCrypto,
    HasCopyright: hasCopyright,
    CntImages: imgMatches.length,
    CntFilesCSS: cssMatches.length,
    CntFilesJS: jsMatches.length,
    CntSelfHRef: cntSelfHRef,
    CntEmptyRef: cntEmptyRef,
    CntExternalRef: cntExternalRef,
    CntPopup: popupMatches.length,
    CntIFrame: iframeMatches.length,
    IsUnreachable: 0
  };
}

module.exports = {
  LEXICAL_FEATURE_NAMES,
  CONTENT_FEATURE_NAMES,
  HYBRID_FEATURE_NAMES,
  extractLexicalFeatures,
  extractContentFeatures
};
