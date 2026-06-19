"""
V Hunt — Rate Limiting Module
Protects all API endpoints from abuse.
Uses in-memory sliding window — no Redis needed.
"""
import time
import threading
from collections import defaultdict, deque
from functools import wraps
from flask import request, jsonify, g

# ── Config ─────────────────────────────────────────────────────────────────────
RATE_LIMITS = {
    # endpoint_prefix: (requests, per_seconds)
    "api_ai":          (10,  60),   # AI endpoints — 10/min
    "api_scan":        (5,   60),   # VA scans — 5/min
    "api_osint":       (20,  60),   # OSINT — 20/min
    "api_collect":     (3,   60),   # Collection — 3/min
    "api_mutate":      (10,  60),   # Mutation — 10/min
    "api_predict":     (10,  60),   # Predictions — 10/min
    "api_darkweb":     (15,  60),   # Dark web — 15/min
    "api_sigma":       (20,  60),   # Sigma — 20/min
    "api_playbook":    (10,  60),   # Playbook — 10/min
    "api_hunt":        (10,  60),   # Hunt queries — 10/min
    "api_emulate":     (10,  60),   # Emulation — 10/min
    "api_default":     (60,  60),   # Default — 60/min
    "login":           (10, 300),   # Login — 10 per 5 min (brute force protection)
}

_lock    = threading.Lock()
_windows = defaultdict(deque)   # key -> deque of timestamps
_blocked = {}                   # key -> unblock_time

def _get_client_ip():
    """Get real client IP, handling proxies."""
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"

def _get_limit(endpoint):
    """Get rate limit config for an endpoint."""
    for prefix, limit in RATE_LIMITS.items():
        if prefix in endpoint:
            return limit
    return RATE_LIMITS["api_default"]

def check_rate_limit(endpoint=None):
    """
    Check if request is within rate limit.
    Returns (allowed: bool, retry_after: int)
    """
    ip       = _get_client_ip()
    ep       = endpoint or request.endpoint or "unknown"
    key      = f"{ip}:{ep}"
    max_req, window = _get_limit(ep)
    now      = time.time()

    with _lock:
        # Check if blocked
        if key in _blocked:
            if now < _blocked[key]:
                retry = int(_blocked[key] - now)
                return False, retry
            else:
                del _blocked[key]

        # Sliding window
        dq = _windows[key]
        # Remove expired entries
        while dq and dq[0] < now - window:
            dq.popleft()

        if len(dq) >= max_req:
            # Block for window duration
            _blocked[key] = now + window
            # Clean up window entry
            _windows.pop(key, None)
            return False, window

        dq.append(now)
        remaining = max_req - len(dq)
        return True, remaining

def rate_limit(f):
    """Decorator to apply rate limiting to a route."""
    @wraps(f)
    def decorated(*args, **kwargs):
        allowed, info = check_rate_limit()
        if not allowed:
            return jsonify({
                "error":       "Rate limit exceeded",
                "retry_after": info,
                "message":     f"Too many requests. Try again in {info} seconds."
            }), 429
        return f(*args, **kwargs)
    return decorated

def get_rate_limit_stats():
    """Get current rate limit statistics."""
    now = time.time()
    with _lock:
        active_windows = len(_windows)
        blocked_ips    = sum(1 for t in _blocked.values() if t > now)
        top_consumers  = []
        for key, dq in list(_windows.items()):
            valid = [t for t in dq if t > now - 60]
            if valid:
                ip, ep = key.rsplit(":", 1) if ":" in key else (key, "unknown")
                top_consumers.append({"ip": ip, "endpoint": ep, "requests_per_min": len(valid)})
        top_consumers.sort(key=lambda x: x["requests_per_min"], reverse=True)
    return {
        "active_clients":  active_windows,
        "blocked_ips":     blocked_ips,
        "top_consumers":   top_consumers[:10],
        "limits":          {k: {"requests": v[0], "window_seconds": v[1]} for k,v in RATE_LIMITS.items()},
    }

def cleanup_old_entries():
    """Periodically clean up old window entries."""
    import threading as _t
    def _clean():
        while True:
            time.sleep(300)
            now = time.time()
            with _lock:
                keys_to_del = [k for k,dq in _windows.items() if not dq or dq[-1] < now - 600]
                for k in keys_to_del:
                    del _windows[k]
                expired_blocks = [k for k,t in _blocked.items() if t < now]
                for k in expired_blocks:
                    del _blocked[k]
    _t.Thread(target=_clean, daemon=True, name="RateLimitCleanup").start()

cleanup_old_entries()
