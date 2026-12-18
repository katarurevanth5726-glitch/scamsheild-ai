/**
 * ScamShield AI - Threat Intelligence Memory Cache Service
 * 
 * High-performance, LRU-evicting memory cache for frequently looked-up threat indicators:
 * - Caches exact matches, normalized URLs, domains, and IP reputation results.
 * - Prevents cache stampedes via in-flight request deduplication.
 * - Enforces memory bounds (max 5,000 entries) with least-recently-used eviction.
 * - Supports targeted invalidation on record update or false-positive resolution.
 * - Fail-open: Cache failure or miss safely falls back to direct database lookup.
 */

const MAX_CACHE_ENTRIES = 5000;
const DEFAULT_CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes

class IntelligenceCache {
  constructor(maxEntries = MAX_CACHE_ENTRIES, defaultTtlMs = DEFAULT_CACHE_TTL_MS) {
    this.maxEntries = maxEntries;
    this.defaultTtlMs = defaultTtlMs;
    this.store = new Map(); // key -> { value, expiresAt, lastAccessed }
    this.inFlight = new Map(); // key -> Promise
    this.metrics = {
      hits: 0,
      misses: 0,
      evictions: 0,
      invalidations: 0
    };
  }

  _makeKey(type, identifier) {
    return `${String(type).toUpperCase()}:${String(identifier).trim().toLowerCase()}`;
  }

  /**
   * Retrieves a cached value if present and unexpired.
   * @param {string} type
   * @param {string} identifier
   * @returns {any | null}
   */
  get(type, identifier) {
    const key = this._makeKey(type, identifier);
    const item = this.store.get(key);

    if (!item) {
      this.metrics.misses++;
      return null;
    }

    if (Date.now() > item.expiresAt) {
      this.store.delete(key);
      this.metrics.misses++;
      return null;
    }

    item.lastAccessed = Date.now();
    this.metrics.hits++;
    return item.value;
  }

  /**
   * Stores a value in the cache with TTL and LRU enforcement.
   * @param {string} type
   * @param {string} identifier
   * @param {any} value
   * @param {number} [ttlMs]
   */
  set(type, identifier, value, ttlMs = this.defaultTtlMs) {
    if (value === undefined) return;

    const key = this._makeKey(type, identifier);

    // Evict oldest entry if at capacity
    if (this.store.size >= this.maxEntries && !this.store.has(key)) {
      let oldestKey = null;
      let oldestTime = Infinity;
      for (const [k, v] of this.store.entries()) {
        if (v.lastAccessed < oldestTime) {
          oldestTime = v.lastAccessed;
          oldestKey = k;
        }
      }
      if (oldestKey) {
        this.store.delete(oldestKey);
        this.metrics.evictions++;
      }
    }

    this.store.set(key, {
      value,
      expiresAt: Date.now() + Math.max(1000, ttlMs),
      lastAccessed: Date.now()
    });
  }

  /**
   * Prevents cache stampedes by deduplicating concurrent lookups.
   * @param {string} type
   * @param {string} identifier
   * @param {() => Promise<any>} fetchFn
   * @param {number} [ttlMs]
   * @returns {Promise<any>}
   */
  async getOrFetch(type, identifier, fetchFn, ttlMs) {
    const cached = this.get(type, identifier);
    if (cached !== null) return cached;

    const key = this._makeKey(type, identifier);

    if (this.inFlight.has(key)) {
      return this.inFlight.get(key);
    }

    const fetchPromise = (async () => {
      try {
        const result = await fetchFn();
        if (result && result.matched) {
          this.set(type, identifier, result, ttlMs);
        }
        return result;
      } finally {
        this.inFlight.delete(key);
      }
    })();

    this.inFlight.set(key, fetchPromise);
    return fetchPromise;
  }

  /**
   * Invalidates a specific cached indicator (e.g. upon update or false positive).
   * @param {string} type
   * @param {string} identifier
   */
  invalidate(type, identifier) {
    const key = this._makeKey(type, identifier);
    if (this.store.delete(key)) {
      this.metrics.invalidations++;
      return true;
    }
    return false;
  }

  /**
   * Resets and clears the entire cache.
   */
  clear() {
    this.store.clear();
    this.inFlight.clear();
  }

  /**
   * Returns cache observability metrics.
   */
  getStats() {
    const totalRequests = this.metrics.hits + this.metrics.misses;
    const hitRatePct = totalRequests > 0
      ? Number(((this.metrics.hits / totalRequests) * 100).toFixed(2))
      : 0.0;

    return {
      size: this.store.size,
      maxEntries: this.maxEntries,
      hitRatePct,
      ...this.metrics
    };
  }
}

export const threatIntelligenceCache = new IntelligenceCache();

