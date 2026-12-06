const { isUrlBlocked, isIpBlocked } = require('../storage/feedStore');
const dns = require('dns').promises;

async function checkFeedIntelligence(url) {
  let score = 25;
  const maxScore = 25;
  const findings = [];
  
  // URL/domain check
  const urlMatch = isUrlBlocked(url);
  if (urlMatch) {
    return {
      score: 0,
      maxScore,
      status: 'danger',
      blocked: true,
      source: urlMatch.source,
      threat_type: urlMatch.threat_type,
      matchType: urlMatch.matchType,
      findings: [`✗ URL/domain blocked by ${urlMatch.source} (${urlMatch.threat_type}) (-25 pts)`],
      mandate: 'malicious'
    };
  }
  
  // Resolve IP and check reputation (bounded timeout)
  let resolvedIp = null;
  try {
    const hostname = new URL(url.startsWith('http') ? url : `https://${url}`).hostname;
    let timer;
    const addresses = await Promise.race([
      dns.lookup(hostname, { all: false }),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('DNS lookup timeout')), 2000);
      })
    ]).finally(() => {
      if (timer) clearTimeout(timer);
    });
    const ip = addresses.address;
    resolvedIp = ip;
    
    const ipMatch = isIpBlocked(ip);
    if (ipMatch) {
      score = Math.max(0, score - 20);
      findings.push(`✗ Resolved IP ${ip} flagged by ${ipMatch.source} (-20 pts)`);
      return {
        score,
        maxScore,
        status: score < 10 ? 'danger' : 'warning',
        ip,
        ipBlocked: true,
        source: ipMatch.source,
        findings
      };
    }
  } catch (dnsErr) {
    // DNS failure — not a feed issue
  }

  findings.push('✓ No matches found in OpenPhish, PhishTank, URLhaus, or Spamhaus feeds');
  if (resolvedIp) {
    findings.push(`✓ Resolved IP ${resolvedIp} is clean across threat intelligence feeds`);
  }
  
  return {
    score,
    maxScore,
    status: 'safe',
    findings
  };
}

module.exports = { checkFeedIntelligence };
