const fs = require('fs');
const path = require('path');
const { extractFeatures: extractBaselineFeatures } = require('../../ml/features/urlFeatureExtractor');
const {
  extractLexicalFeatures,
  extractContentFeatures
} = require('../../ml/features/stealthPhisherFeatures');

const MODEL_DIR = path.join(__dirname, '../../ml/models/url_classifier');
const LEXICAL_MODEL_PATH = path.join(MODEL_DIR, 'model_lexical.json');
const HYBRID_MODEL_PATH = path.join(MODEL_DIR, 'model_hybrid.json');
const BASELINE_MODEL_PATH = path.join(MODEL_DIR, 'model.json');
const BASELINE_METADATA_PATH = path.join(MODEL_DIR, 'metadata.json');

let lexicalModel = null;
let hybridModel = null;
let baselineModel = null;
let baselineMetadata = null;
let initialized = false;

function loadModel() {
  initialized = true;
  try {
    if (fs.existsSync(LEXICAL_MODEL_PATH)) {
      lexicalModel = JSON.parse(fs.readFileSync(LEXICAL_MODEL_PATH, 'utf8'));
      console.log(`[MLEvaluator] Loaded StealthPhisher Lexical model: ${lexicalModel.length} trees (26 features).`);
    }
    if (fs.existsSync(HYBRID_MODEL_PATH)) {
      hybridModel = JSON.parse(fs.readFileSync(HYBRID_MODEL_PATH, 'utf8'));
      console.log(`[MLEvaluator] Loaded StealthPhisher Hybrid model: ${hybridModel.length} trees (56 features).`);
    }
    if (!lexicalModel && !hybridModel && fs.existsSync(BASELINE_MODEL_PATH) && fs.existsSync(BASELINE_METADATA_PATH)) {
      baselineModel = JSON.parse(fs.readFileSync(BASELINE_MODEL_PATH, 'utf8'));
      baselineMetadata = JSON.parse(fs.readFileSync(BASELINE_METADATA_PATH, 'utf8'));
      console.log(`[MLEvaluator] Loaded baseline model: ${baselineModel.length} trees.`);
    }
    if (!lexicalModel && !hybridModel && !baselineModel) {
      console.warn('[MLEvaluator] No trained ML model files found.');
    }
  } catch (err) {
    console.error('[MLEvaluator] Failed to load model:', err.message);
  }
}

function isModelAvailable() {
  if (!initialized) {
    loadModel();
  }
  return Boolean(lexicalModel || hybridModel || baselineModel);
}

function evaluateTree(node, features) {
  if (node.leaf !== undefined) {
    return node.leaf;
  }
  const featureVal = features[node.split] ?? 0;
  if (featureVal <= node.threshold) {
    return evaluateTree(node.yes, features);
  }
  return evaluateTree(node.no, features);
}

function scoreBinaryEnsemble(trees, features) {
  let sumSafe = 0;
  let sumPhish = 0;
  for (const tree of trees) {
    const probs = evaluateTree(tree, features);
    sumSafe += probs[0] ?? 0;
    sumPhish += probs[1] ?? 0;
  }
  const n = Math.max(1, trees.length);
  return {
    pSafe: sumSafe / n,
    pPhishing: sumPhish / n
  };
}

async function classifyUrl(url, options = {}) {
  if (!initialized) {
    loadModel();
  }

  if (!lexicalModel && !hybridModel && !baselineModel) {
    return {
      available: false,
      mode: 'offline',
      safeProbability: 1.0,
      phishingProbability: 0.0,
      malwareProbability: 0.0,
      verdict: 'safe',
      score: 0,
      maxScore: 10,
      status: 'skipped',
      findings: ['ℹ Lexical ML model offline — excluded from total score calculation']
    };
  }

  const hasUsableHtml =
    typeof options.html === 'string' &&
    options.html.length > 100 &&
    !(typeof options.statusCode === 'number' && options.statusCode >= 400);

  // 1. Dual-Mode StealthPhisher Routing
  if (hybridModel && hasUsableHtml) {
    const features = {
      ...extractLexicalFeatures(url),
      ...extractContentFeatures(options.html, url)
    };
    const { pSafe, pPhishing } = scoreBinaryEnsemble(hybridModel, features);
    return buildBinaryResult(pSafe, pPhishing, 'hybrid', 56, 'Hybrid URL+HTML ML analysis (56 features)');
  }

  if (lexicalModel) {
    const features = extractLexicalFeatures(url);
    const { pSafe, pPhishing } = scoreBinaryEnsemble(lexicalModel, features);
    return buildBinaryResult(pSafe, pPhishing, 'lexical', 26, 'Lexical URL ML analysis (26 features)');
  }

  // 2. Fallback to baseline 3-class model
  const features = extractBaselineFeatures(url);
  const sums = [0, 0, 0];
  for (const tree of baselineModel) {
    const probs = evaluateTree(tree, features);
    sums[0] += probs[0] ?? 0;
    sums[1] += probs[1] ?? 0;
    sums[2] += probs[2] ?? 0;
  }

  const numTrees = Math.max(1, baselineModel.length);
  const pSafe = sums[0] / numTrees;
  const pPhishing = sums[1] / numTrees;
  const pMalware = sums[2] / numTrees;

  let verdict = 'safe';
  let score = 10;
  let status = 'safe';
  const findings = [];

  if (pPhishing > pSafe && pPhishing >= pMalware) {
    verdict = 'phishing';
    score = Math.max(0, Math.round(10 * (1 - pPhishing)));
    status = score < 4 ? 'danger' : 'warning';
    findings.push(`✗ Phishing probability: ${(pPhishing * 100).toFixed(1)}% — suspicious lexical patterns (-${10 - score} pts)`);
  } else if (pMalware > pSafe && pMalware >= pPhishing) {
    verdict = 'malware';
    score = Math.max(0, Math.round(10 * (1 - pMalware)));
    status = score < 4 ? 'danger' : 'warning';
    findings.push(`✗ Malware probability: ${(pMalware * 100).toFixed(1)}% — suspicious URL distribution patterns (-${10 - score} pts)`);
  } else {
    const suspectProb = pPhishing + pMalware;
    if (suspectProb > 0.3) {
      score = Math.round(10 * (1 - suspectProb));
      status = 'warning';
      findings.push(`⚠ Moderate lexical suspicion (threat probability: ${(suspectProb * 100).toFixed(1)}%) (-${10 - score} pts)`);
    } else {
      findings.push(`✓ Phishing probability: ${(pPhishing * 100).toFixed(1)}% (Benign)`);
      findings.push(`✓ Safe lexical confidence: ${(pSafe * 100).toFixed(1)}%`);
    }
  }

  return {
    available: true,
    mode: 'baseline',
    featureCount: Object.keys(features).length,
    safeProbability: parseFloat(pSafe.toFixed(4)),
    phishingProbability: parseFloat(pPhishing.toFixed(4)),
    malwareProbability: parseFloat(pMalware.toFixed(4)),
    verdict,
    score,
    maxScore: 10,
    status,
    findings
  };
}

function buildBinaryResult(pSafe, pPhishing, mode, featureCount, modeLabel) {
  let verdict = 'safe';
  let score = 10;
  let status = 'safe';
  const findings = [];

  if (pPhishing >= 0.7) {
    verdict = 'phishing';
    score = Math.max(0, Math.round(10 * (1 - pPhishing)));
    status = score < 4 ? 'danger' : 'warning';
    findings.push(`✗ ${modeLabel}: ${(pPhishing * 100).toFixed(1)}% phishing probability (-${10 - score} pts)`);
  } else if (pPhishing >= 0.45) {
    verdict = 'suspicious';
    score = Math.max(4, Math.round(10 * (1 - pPhishing)));
    status = 'warning';
    findings.push(`⚠ ${modeLabel}: ${(pPhishing * 100).toFixed(1)}% phishing probability (-${10 - score} pts)`);
  } else {
    findings.push(`✓ ${modeLabel}: ${(pPhishing * 100).toFixed(1)}% phishing probability`);
    findings.push(`✓ Safe confidence: ${(pSafe * 100).toFixed(1)}%`);
  }

  return {
    available: true,
    mode,
    featureCount,
    safeProbability: parseFloat(pSafe.toFixed(4)),
    phishingProbability: parseFloat(pPhishing.toFixed(4)),
    malwareProbability: 0,
    verdict,
    score,
    maxScore: 10,
    status,
    findings
  };
}

module.exports = { classifyUrl, loadModel, isModelAvailable };
