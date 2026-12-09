interface Bucket {
  count: number;
  resetAt: number;
}

const MAX_STORE_SIZE = 10_000;

declare global {
  var __genesis27RateLimitStore: Map<string, Bucket> | undefined;
}

function getStore(): Map<string, Bucket> {
  if (!globalThis.__genesis27RateLimitStore) {
    globalThis.__genesis27RateLimitStore = new Map<string, Bucket>();
  }
  return globalThis.__genesis27RateLimitStore;
}

function pruneExpired(store: Map<string, Bucket>, now: number) {
  if (store.size < MAX_STORE_SIZE) return;
  for (const [k, bucket] of store.entries()) {
    if (bucket.resetAt <= now) {
      store.delete(k);
    }
  }
  while (store.size >= MAX_STORE_SIZE) {
    const firstKey = store.keys().next().value;
    if (!firstKey) break;
    store.delete(firstKey);
  }
}

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
}

export function checkRateLimit(
  key: string,
  limit: number,
  windowMs: number
): RateLimitResult {
  const now = Date.now();
  const store = getStore();
  pruneExpired(store, now);

  const current = store.get(key);
  if (!current || current.resetAt <= now) {
    store.set(key, { count: 1, resetAt: now + windowMs });
    return {
      allowed: true,
      remaining: Math.max(0, limit - 1),
      retryAfterSeconds: Math.ceil(windowMs / 1000),
    };
  }

  if (current.count >= limit) {
    return {
      allowed: false,
      remaining: 0,
      retryAfterSeconds: Math.max(1, Math.ceil((current.resetAt - now) / 1000)),
    };
  }

  current.count += 1;
  return {
    allowed: true,
    remaining: Math.max(0, limit - current.count),
    retryAfterSeconds: Math.max(1, Math.ceil((current.resetAt - now) / 1000)),
  };
}

export function resetRateLimitStore(): void {
  globalThis.__genesis27RateLimitStore?.clear();
}
