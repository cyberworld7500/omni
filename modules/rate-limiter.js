#!/usr/bin/env node
/**
 * RATE LIMITER PRO — Adaptive Target-Aware Rate Limiter
 * - Per-target token bucket rate limiting
 * - Adaptive backoff on WAF/429 detection
 * - Global concurrency semaphore
 * - Circuit breaker integration
 */
class RateLimiter {
  constructor(config = {}) {
    this.defaultRPS = config.defaultRPS || 20;
    this.maxConcurrent = config.maxConcurrent || 16;
    this.backoffMultiplier = config.backoffMultiplier || 2;
    this.maxBackoffRPS = config.maxBackoffRPS || 2;
    this.cooldownMs = config.cooldownMs || 30000;

    this.buckets = new Map();
    this.activeCount = 0;
    this.waitQueue = [];
    this.metrics = { requests: 0, throttled: 0, backoffs: 0 };
  }

  _getBucket(target) {
    const key = target || '__global__';
    if (!this.buckets.has(key)) {
      this.buckets.set(key, {
        tokens: this.defaultRPS,
        lastRefill: Date.now(),
        maxTokens: this.defaultRPS,
        rps: this.defaultRPS,
        backoffUntil: 0,
      });
    }
    return this.buckets.get(key);
  }

  async acquire(target) {
    const bucket = this._getBucket(target);
    this.metrics.requests++;

    // Check backoff
    if (bucket.backoffUntil > Date.now()) {
      const waitMs = bucket.backoffUntil - Date.now();
      if (waitMs > 0) {
        await new Promise(r => setTimeout(r, Math.min(waitMs, 5000)));
      }
    }

    // Wait for global concurrency slot
    while (this.activeCount >= this.maxConcurrent) {
      await new Promise(r => {
        this.waitQueue.push(r);
        setTimeout(() => {
          const idx = this.waitQueue.indexOf(r);
          if (idx > -1) this.waitQueue.splice(idx, 1);
        }, 30000);
      });
    }

    this.activeCount++;

    // Token bucket refill
    const now = Date.now();
    const elapsed = (now - bucket.lastRefill) / 1000;
    bucket.tokens = Math.min(bucket.maxTokens, bucket.tokens + elapsed * bucket.rps);
    bucket.lastRefill = now;

    if (bucket.tokens < 1) {
      const waitMs = Math.ceil((1 - bucket.tokens) / bucket.rps * 1000);
      this.metrics.throttled++;
      await new Promise(r => setTimeout(r, Math.min(waitMs, 5000)));
      bucket.tokens = 1;
    }

    bucket.tokens -= 1;
    return true;
  }

  release(target) {
    this.activeCount = Math.max(0, this.activeCount - 1);
    if (this.waitQueue.length > 0) {
      const resolve = this.waitQueue.shift();
      if (resolve) resolve();
    }
  }

  throttleTarget(target) {
    const bucket = this._getBucket(target);
    bucket.rps = Math.max(this.maxBackoffRPS, Math.floor(bucket.rps / this.backoffMultiplier));
    bucket.backoffUntil = Date.now() + this.cooldownMs;
    bucket.tokens = Math.min(bucket.tokens, bucket.rps);
    this.metrics.backoffs++;
  }

  resetTarget(target) {
    const bucket = this._getBucket(target);
    bucket.rps = this.defaultRPS;
    bucket.backoffUntil = 0;
    bucket.tokens = Math.min(bucket.tokens, this.defaultRPS);
  }

  getMetrics() {
    return {
      ...this.metrics,
      activeConcurrency: this.activeCount,
      queueLength: this.waitQueue.length,
      trackedTargets: this.buckets.size,
    };
  }
}

module.exports = RateLimiter;
