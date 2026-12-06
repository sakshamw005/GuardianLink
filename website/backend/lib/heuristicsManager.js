const fs = require('fs');
const path = require('path');
const { extractSignals } = require('./signalExtractor');

const DATA_FILE =
  process.env.HEURISTICS_FILE ||
  path.join(__dirname, '..', 'data', 'heuristics.json');

fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });

let heuristics = { version: '1.0', description: '', rules: [] };
let loaded = false;

// ===== SCORING POLICY =====
const MAX_RULE_PENALTY = 15;     // max risk points per single rule
const MAX_TOTAL_PENALTY = 25;    // cap total heuristic risk at 25/25
const MAX_SCORE = 25;
// =========================

function load() {
  try {
    heuristics = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    loaded = true;
    return heuristics;
  } catch {
    heuristics = { version: '1.0', description: '', rules: [] };
    fs.writeFileSync(DATA_FILE, JSON.stringify(heuristics, null, 2));
    loaded = true;
    return heuristics;
  }
}

function save() {
  fs.writeFileSync(DATA_FILE, JSON.stringify(heuristics, null, 2));
}

function getAll() {
  if (!loaded) load();
  return heuristics;
}

function isFiniteNumber(value) {
  return typeof value === 'number' && Number.isFinite(value);
}

function matchesCondition(condition, signals) {
  if (!condition || typeof condition !== 'object') return false;

  for (const [key, expected] of Object.entries(condition)) {
    if (key.endsWith('_gte')) {
      const base = key.slice(0, -4);
      const actual = signals[base];
      if (!isFiniteNumber(actual) || !(actual >= expected)) return false;
      continue;
    }

    if (key.endsWith('_gt')) {
      const base = key.slice(0, -3);
      const actual = signals[base];
      if (!isFiniteNumber(actual) || !(actual > expected)) return false;
      continue;
    }

    if (key.endsWith('_lte')) {
      const base = key.slice(0, -4);
      const actual = signals[base];
      if (!isFiniteNumber(actual) || !(actual <= expected)) return false;
      continue;
    }

    if (key.endsWith('_lt')) {
      const base = key.slice(0, -3);
      const actual = signals[base];
      // Strict numeric guard: null / undefined / NaN must NEVER satisfy `< N`
      if (!isFiniteNumber(actual) || !(actual < expected)) return false;
      continue;
    }

    if (key.endsWith('_in')) {
      const base = key.slice(0, -3);
      const actual = signals[base];
      if (actual === undefined || actual === null || !Array.isArray(expected)) return false;
      if (!expected.includes(actual)) return false;
      continue;
    }

    if (key.endsWith('_any')) {
      const base = key.slice(0, -4);
      const actual = signals[base];
      if (!Array.isArray(expected) || actual === undefined || actual === null) return false;
      if (Array.isArray(actual)) {
        if (!expected.some(v => actual.includes(v))) return false;
      } else if (typeof actual === 'string') {
        const lowerActual = actual.toLowerCase();
        if (!expected.some(v => lowerActual.includes(String(v).toLowerCase()))) return false;
      } else {
        return false;
      }
      continue;
    }

    const actual = signals[key];
    if (actual === undefined || actual === null) return false;

    if (Array.isArray(expected)) {
      if (!expected.includes(actual)) return false;
    } else if (actual !== expected) {
      return false;
    }
  }

  return true;
}

function getRulePenalty(rule) {
  const raw =
    typeof rule.score === 'number'
      ? rule.score
      : typeof rule.scoreImpact === 'number'
      ? Math.abs(rule.scoreImpact)
      : MAX_RULE_PENALTY;
  return Math.min(Math.max(0, raw), MAX_RULE_PENALTY);
}

function evaluate(url, context = {}, options = {}) {
  if (!loaded) load();

  const signals = extractSignals(url, context);
  const rulesList = Array.isArray(options.rules) ? options.rules : heuristics.rules || [];

  // Pick the highest-severity matching rule per family so compound rules override fallbacks
  const bestByFamily = new Map();

  for (const rule of rulesList) {
    if (!rule || rule.active === false) continue;

    const condition = rule.condition || rule.conditions;
    if (!matchesCondition(condition, signals)) continue;

    const family = rule.family || rule.id?.split(':')[0] || rule.id;
    const penalty = getRulePenalty(rule);
    const existing = bestByFamily.get(family);

    if (!existing || penalty > existing.penalty) {
      bestByFamily.set(family, { rule, penalty });
    }
  }

  const matchedEntries = Array.from(bestByFamily.values()).sort(
    (a, b) => b.penalty - a.penalty
  );

  const matchedRules = [];
  let totalSuspicion = 0;

  for (const { rule, penalty } of matchedEntries) {
    matchedRules.push(rule);
    totalSuspicion += penalty;

    if (options.persist !== false && process.env.NODE_ENV !== 'test') {
      rule.lastSeenAt = new Date().toISOString();
      rule.confidence =
        typeof rule.confidence === 'number'
          ? Math.min(1, Number((rule.confidence + 0.05).toFixed(3)))
          : 0.55;
    }
  }

  totalSuspicion = Math.min(totalSuspicion, MAX_TOTAL_PENALTY);
  const score = Math.max(0, MAX_SCORE - totalSuspicion);

  let status = 'safe';
  if (totalSuspicion >= 15) status = 'danger';
  else if (totalSuspicion >= 7) status = 'warning';

  if (options.persist !== false && process.env.NODE_ENV !== 'test' && matchedRules.length > 0) {
    save();
  }

  const ruleFindings = matchedEntries.map(({ rule, penalty }) => ({
    id: rule.id,
    category: rule.category || rule.id?.split(':')[0] || 'behavior',
    description: rule.description,
    scoreImpact: penalty,
    confidence: rule.confidence ?? 0.55,
    severity: penalty >= 7 ? 'danger' : 'warning'
  }));

  const findings =
    ruleFindings.length > 0
      ? ruleFindings
      : ['✓ 0 suspicious heuristic rules triggered (clean URL, domain, and behavior profile)'];

  return {
    matchedRules,
    totalSuspicion,
    riskScore: totalSuspicion,
    score,
    maxScore: MAX_SCORE,
    status,
    findings,
    hitCount: ruleFindings.length
  };
}

function validate() {
  if (!loaded) load();
  const problems = [];
  const seenIds = new Set();

  for (const rule of heuristics.rules || []) {
    if (!rule.id) {
      problems.push({ type: 'missing_id', rule });
      continue;
    }
    if (seenIds.has(rule.id)) {
      problems.push({ type: 'duplicate_id', id: rule.id });
    }
    seenIds.add(rule.id);

    const condition = rule.condition || rule.conditions;
    if (!condition || typeof condition !== 'object' || Object.keys(condition).length === 0) {
      problems.push({ type: 'invalid_condition', id: rule.id });
    }
  }

  return problems;
}

module.exports = { load, getAll, evaluate, validate, matchesCondition };
