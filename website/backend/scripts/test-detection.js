const { bulkInsertUrls, bulkInsertDomains, bulkInsertIps, getFeedStats } = require('../lib/storage/feedStore');
const { checkFeedIntelligence } = require('../lib/intelligence/feedLookup');
const { rdapLookup } = require('../lib/rdap/rdapLookup');
const { classifyUrl } = require('../lib/ml/mlEvaluator');
const { extractFeatures } = require('../ml/features/urlFeatureExtractor');

async function runTests() {
  console.log('🧪 Starting layered detection system verification...');
  let failed = 0;

  // Helper to assert
  function assert(condition, message) {
    if (!condition) {
      console.error(`❌ FAIL: ${message}`);
      failed++;
    } else {
      console.log(`✅ PASS: ${message}`);
    }
  }

  // --- 1. Feed Intelligence Tests ---
  console.log('\n--- 1. Testing Feed Intelligence (Layer 1) ---');
  try {
    bulkInsertUrls([{
      url: 'http://test-malicious-url.com/path',
      domain: 'test-malicious-url.com',
      source: 'test_feed',
      threat_type: 'malware',
      confidence: 1.0
    }]);

    bulkInsertDomains([{
      domain: 'blocked-by-domain.tk',
      source: 'test_feed',
      threat_type: 'phishing',
      confidence: 0.9
    }]);

    bulkInsertIps([{
      cidr: '198.51.100.0/24', // TEST-NET-2 range
      source: 'test_feed',
      threat_type: 'botnet'
    }]);

    const stats = getFeedStats();
    assert(stats.urls > 0, 'Feed database has registered URLs');

    // Test exact URL match
    const matchUrl = await checkFeedIntelligence('http://test-malicious-url.com/path');
    assert(matchUrl.blocked === true && matchUrl.source === 'test_feed', 'Exact URL feed block triggers');

    // Test domain block
    const matchDomain = await checkFeedIntelligence('https://blocked-by-domain.tk/login');
    assert(matchDomain.blocked === true && matchDomain.matchType === 'domain', 'Domain feed block triggers');

    // Test IP CIDR range block
    const matchIp = await checkFeedIntelligence('http://198.51.100.42');
    assert(matchIp.ipBlocked === true && matchIp.source === 'test_feed', 'IP CIDR block triggers');

  } catch (err) {
    console.error('Error in Feed Intelligence verification:', err.message);
    failed++;
  }

  // --- 2. RDAP Lookup Tests ---
  console.log('\n--- 2. Testing RDAP Lookups (Layer 3) ---');
  try {
    const rdap = await rdapLookup('https://google.com');
    assert(rdap.available === true, 'RDAP lookup retrieves registration info');
    assert(rdap.ageInDays > 365, 'google.com age calculated correctly');
    assert(rdap.score >= 8, 'google.com has a high reputation score');
  } catch (err) {
    console.error('Error in RDAP verification:', err.message);
    failed++;
  }

  // --- 3. ML Feature Extractor & Evaluator Tests ---
  console.log('\n--- 3. Testing Lexical ML URL Classifier (Layer 2) ---');
  try {
    const features = extractFeatures('https://secure-login.paypa1.xyz/verify?user=test');
    assert(features.url_length > 0, 'Lexical feature extraction runs successfully');
    assert(features.is_suspicious_tld === 1, 'Suspicious TLD feature detected');
    assert(features.brand_in_hostname === 1, 'Brand similarity (paypa1) feature detected');
    assert(features.has_phishing_words === 1, 'Phishing words in path/query detected');

    const classification = await classifyUrl('https://google.com');
    assert(classification.available !== undefined, 'ML classification returns a valid result structure');
  } catch (err) {
    console.error('Error in ML verification:', err.message);
    failed++;
  }

  console.log('\n------------------------------------------------');
  if (failed === 0) {
    console.log('🎉 SUCCESS: All verification tests passed!');
  } else {
    console.error(`💥 FAILURE: ${failed} tests failed!`);
    process.exit(1);
  }
}

runTests().catch(console.error);
