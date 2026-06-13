"""
Canonical sink classification for baseplain.

ONE classify function shared by security_audit, data_flow and mutations so
the same call chain can never be classified differently per feature.
classify_call() is pure: it looks only at the member-expression parts and
the project's SinkRegistry — never at raw source text.

Kinds:
    db_write     ORM/database write (prisma.user.create, tx.x.update, Model.save)
    cache_write  Redis/KV-style cache write (redis.set, kv.del)
    queue        Queue/job enqueue (queue.add, emailQueue.addBulk)
    api_call     Outbound HTTP (fetch — caller still checks the HTTP method)
    state        State mutation (setState, dispatch, push, setX pattern)
    fs           Filesystem write (fs.writeFile)
    read_only    DB/cache read — a sink-shaped call with no side effect
    None         Not a sink

Confidence:
    high    explicit registry marker / client name / exact method-set match
    medium  heuristic match (chain-shape fallback, setX pattern,
            'redis' substring in the object name)

Precedence mirrors the historical per-feature order: DB chain (marker, then
shape fallback) first, then Mongoose model calls, fs, cache, queue, state.
"""

from typing import Dict

from .sink_registry import ORM_PRESETS


# Cache method sets — union of the sets previously duplicated in
# data_flow.py and mutations.py.
CACHE_WRITE_METHODS = frozenset({
    'set', 'del', 'hset', 'hdel', 'sadd', 'srem', 'lpush', 'rpush',
    'zadd', 'zrem', 'setex', 'psetex', 'expire', 'mset', 'append',
    'incr', 'decr', 'flushdb', 'flushall', 'rename',
})

CACHE_READ_METHODS = frozenset({
    'get', 'hget', 'hgetall', 'smembers', 'sismember', 'lrange',
    'zrange', 'zscore', 'exists', 'ttl', 'keys', 'scan', 'mget',
})

# Built-in cache client variable names (mutations + data_flow built-ins merged)
_CACHE_CLIENT_NAMES = frozenset({
    'redis', 'redisClient', 'redisConnection', 'redisEvictConnection',
    'ioredis', 'kv', 'cache', 'store',
})

# BullMQ-style write methods (always active, even without ecosystem config)
_QUEUE_BASE_METHODS = frozenset({'add', 'addBulk', 'obliterate', 'drain'})

# Object-name fragments that mark a queue/job client
_QUEUE_OBJ_HINTS = ('queue', 'job', 'worker', 'scheduler', 'task',
                    'agenda', 'boss', 'inngest', 'qstash')

_NO_SINK = {'kind': None, 'confidence': None, 'object': None,
            'method': None, 'model': None, 'orm': None, 'marker': None}


def _orm_for_chain_marker(marker, registry) -> str:
    """Map a matched db_chain_marker back to the ORM that contributed it."""
    for orm in registry.active_orms:
        if marker in ORM_PRESETS.get(orm, {}).get('db_chain_markers', []):
            return orm
    return 'unknown'


def classify_call(member_parts: list, registry) -> Dict:
    """Classify a call chain as a sink.

    Args:
        member_parts: member expression parts, e.g. ['prisma', 'user', 'create']
                      (a bare identifier call is a single-element list)
        registry: the project's SinkRegistry

    Returns:
        {'kind': 'db_write'|'cache_write'|'queue'|'api_call'|'state'|'fs'
                 |'read_only'|None,
         'confidence': 'high'|'medium'|None,
         'object': first part, 'method': last part,
         'model': DB model/table name (db kinds only),
         'orm': ORM name (db kinds only),
         'marker': matched db_chain_marker (marker-based db kinds only)}
    """
    if not member_parts:
        return dict(_NO_SINK)

    method = member_parts[-1]
    obj = member_parts[0]
    result = dict(_NO_SINK, object=obj, method=method)

    # ── 1. DB chain via explicit registry markers / custom client names ──
    markers = list(registry.db_chain_markers) + list(registry.custom_db_client_names)
    marker_hit = next((m for m in markers if m in member_parts), None)
    if marker_hit is not None:
        if registry.is_db_write_method(method):
            return dict(result, kind='db_write', confidence='high',
                        model=registry.extract_db_model(member_parts),
                        orm=_orm_for_chain_marker(marker_hit, registry),
                        marker=marker_hit)
        if registry.is_db_read_method(method):
            return dict(result, kind='read_only', confidence='high',
                        model=registry.extract_db_model(member_parts),
                        orm=_orm_for_chain_marker(marker_hit, registry),
                        marker=marker_hit)

    # ── 2. DB chain-shape fallback (lowercase model + known method, no marker) ──
    elif registry.is_db_chain(member_parts):
        if registry.is_db_write_method(method):
            return dict(result, kind='db_write', confidence='medium',
                        model=registry.extract_db_model(member_parts),
                        orm='unknown')
        if registry.is_db_read_method(method):
            return dict(result, kind='read_only', confidence='medium',
                        model=registry.extract_db_model(member_parts),
                        orm='unknown')

    # ── 3. Mongoose-style direct model calls: User.create(), doc Model.updateOne() ──
    if (registry.uses_orm('mongoose') and len(member_parts) >= 2
            and member_parts[-2][0:1].isupper()):
        if registry.is_db_write_method(method):
            return dict(result, kind='db_write', confidence='high',
                        model=member_parts[-2], orm='mongoose')
        if registry.is_db_read_method(method):
            return dict(result, kind='read_only', confidence='high',
                        model=member_parts[-2], orm='mongoose')

    # ── 4. Filesystem writes ──
    if obj == 'fs' and registry.is_fs_method(method):
        return dict(result, kind='fs', confidence='high')

    # ── 5. Cache clients (Redis / Upstash / Vercel KV) ──
    is_cache_client = (
        obj in _CACHE_CLIENT_NAMES
        or obj in registry.custom_redis_client_names
        or obj in registry.auto_cache_client_classes
    )
    if is_cache_client or 'redis' in obj.lower():
        conf = 'high' if is_cache_client else 'medium'
        if method in CACHE_WRITE_METHODS:
            return dict(result, kind='cache_write', confidence=conf)
        if method in CACHE_READ_METHODS:
            return dict(result, kind='read_only', confidence=conf)

    # ── 6. Queue clients (BullMQ + ecosystem providers) ──
    is_queue_obj = ('queue' in obj.lower() or 'Queue' in obj
                    or obj in registry.custom_queue_client_names)
    if is_queue_obj and method in _QUEUE_BASE_METHODS:
        return dict(result, kind='queue', confidence='high')
    if (registry.queue_provider_write_methods
            and method in registry.queue_provider_write_methods
            and (is_queue_obj
                 or any(h in obj.lower() for h in _QUEUE_OBJ_HINTS))):
        return dict(result, kind='queue', confidence='high')

    # ── 7. State mutations ──
    if method in registry.state_methods:
        return dict(result, kind='state', confidence='high')
    if (registry.detect_set_pattern and method.startswith('set')
            and len(method) > 3 and method[3].isupper()):
        return dict(result, kind='state', confidence='medium')

    # ── 8. Outbound HTTP ──
    if method == 'fetch':
        return dict(result, kind='api_call', confidence='medium')

    return result
