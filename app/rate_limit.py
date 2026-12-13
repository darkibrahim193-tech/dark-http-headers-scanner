"""Thread-safe, bounded, process-local rate limiting (Phase 07).

DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM

Sliding-window limiter with a lock (concurrent requests cannot race
past the limit), expired-entry cleanup, and a hard cap on tracked
keys so memory cannot grow without bound.

IMPORTANT: storage is process-local. With multiple Gunicorn workers
each worker keeps its own counters, so the effective limit is
approximately limit x workers. This is not distributed or
persistent limiting; a shared backend such as Redis would be
required for that, and is intentionally not mandatory here.
"""

import threading
import time
from collections import OrderedDict, deque


class RateLimiter:
    def __init__(self, max_keys=10000, clock=time.monotonic):
        self._max_keys = max(1, int(max_keys))
        self._clock = clock
        self._lock = threading.Lock()
        self._hits = OrderedDict()  # key -> deque[timestamps]

    def check(self, key, limit, window_seconds=60):
        """Record an attempt if allowed.

        Returns (allowed, retry_after_seconds, remaining).
        A rejected attempt is not recorded.
        """
        now = self._clock()
        with self._lock:
            bucket = self._hits.get(key)
            if bucket is None:
                self._evict_locked(now, window_seconds)
                bucket = deque()
                self._hits[key] = bucket
            else:
                self._hits.move_to_end(key)
            cutoff = now - window_seconds
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(
                    1, int(bucket[0] + window_seconds - now) + 1)
                return False, retry_after, 0
            bucket.append(now)
            return True, 0, max(0, limit - len(bucket))

    def _evict_locked(self, now, window_seconds):
        """Keep storage bounded: drop expired, then oldest keys."""
        if len(self._hits) < self._max_keys:
            return
        cutoff = now - window_seconds
        expired = [key for key, bucket in self._hits.items()
                   if not bucket or bucket[-1] <= cutoff]
        for key in expired:
            del self._hits[key]
        while len(self._hits) >= self._max_keys:
            self._hits.popitem(last=False)

    def clear(self):
        with self._lock:
            self._hits.clear()

    def tracked_keys(self):
        with self._lock:
            return len(self._hits)
