const urlhaus = require('./urlhausFeed');
const phishtank = require('./phishtankFeed');
const openphish = require('./openphishFeed');
const spamhaus = require('./spamhausFeed');
const { getFeedStats, isFeedStale } = require('../storage/feedStore');

const SIX_HOURS_MS = 6 * 60 * 60 * 1000;

// Refresh intervals
const INTERVALS = {
  urlhaus: 30 * 60 * 1000,       // 30 minutes
  phishtank: 6 * 60 * 60 * 1000, // 6 hours
  openphish: 12 * 60 * 60 * 1000,// 12 hours
  spamhaus: 24 * 60 * 60 * 1000  // 24 hours
};

let timers = {};
let startupImmediate = null;

async function refreshAll(force = false) {
  const tasks = [];
  const names = [];

  if (process.env.ABUSECH_AUTH_KEY && (force || isFeedStale('urlhaus', SIX_HOURS_MS))) {
    names.push('urlhaus');
    tasks.push(urlhaus.refresh(force));
  }
  if (force || isFeedStale('phishtank', SIX_HOURS_MS)) {
    names.push('phishtank');
    tasks.push(phishtank.refresh());
  }
  if (force || isFeedStale('openphish', SIX_HOURS_MS)) {
    names.push('openphish');
    tasks.push(openphish.refresh());
  }
  if (force || isFeedStale('spamhaus_drop', SIX_HOURS_MS) || isFeedStale('spamhaus_edrop', SIX_HOURS_MS)) {
    names.push('spamhaus');
    tasks.push(spamhaus.refresh());
  }

  if (tasks.length === 0) {
    const stats = getFeedStats();
    console.log(`[FeedManager] ✓ All feeds fresh (< 6h); using ${stats.urls} URLs, ${stats.ips} IPs from SQLite`);
    return stats;
  }

  console.log(`[FeedManager] Refreshing stale feeds in background: ${names.join(', ')}`);
  const results = await Promise.allSettled(tasks);

  results.forEach((r, i) => {
    if (r.status === 'rejected') {
      console.error(`[FeedManager] ${names[i]} failed:`, r.reason?.message);
    }
  });

  const stats = getFeedStats();
  console.log(`[FeedManager] ✓ Feeds ready: ${stats.urls} URLs, ${stats.domains} domains, ${stats.ips} IPs`);
  return stats;
}

function startScheduler() {
  // Fast startup: avoid full-table COUNT(*) scans on boot; inspect metadata asynchronously
  startupImmediate = setImmediate(() => {
    startupImmediate = null;
    refreshAll(false).catch(err => console.error('[FeedManager] Background refresh error:', err.message));
  });

  if (process.env.ABUSECH_AUTH_KEY) {
    timers.urlhaus = setInterval(() => urlhaus.refresh().catch(console.error), INTERVALS.urlhaus);
  }
  timers.phishtank = setInterval(() => phishtank.refresh().catch(console.error), INTERVALS.phishtank);
  timers.openphish = setInterval(() => openphish.refresh().catch(console.error), INTERVALS.openphish);
  timers.spamhaus = setInterval(() => spamhaus.refresh().catch(console.error), INTERVALS.spamhaus);
  console.log('[FeedManager] ✓ Cached SQLite feed scheduler ready');
}

function stop() {
  if (startupImmediate) {
    clearImmediate(startupImmediate);
    startupImmediate = null;
  }
  Object.values(timers).forEach(clearInterval);
  timers = {};
}

module.exports = { refreshAll, startScheduler, stop, getFeedStats };
