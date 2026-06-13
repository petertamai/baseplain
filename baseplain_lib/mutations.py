"""
Mutation tracking for TypeScript/TSX functions.

Analyzes a function's body to detect side effects: state mutations,
database writes, API calls, cache invalidation, file system operations.
Answers: "what does this function WRITE?"
"""

from pathlib import Path
from typing import List, Dict, Optional, Set
import re
import sys

from .symbol_table import SymbolTable, reparse_file, _get_text
from .call_graph import (_find_function_node, _find_nested_arrow,
                         _collect_member_parts, _follow_reexport_chain)
from .sink_registry import get_registry
from .sink_detector import classify_call


# ─── Mutation categories and patterns ────────────────────────────────────────
# These are module-level defaults, overridden per-run from .baseplain/stack.json
# via the SinkRegistry. Internal helpers read _reg (set in analyze_mutations).

_reg = None  # set at the start of each analyze_mutations() call

# HTTP methods that are writes (universal, not configurable)
HTTP_WRITE_METHODS = frozenset({'POST', 'PUT', 'PATCH', 'DELETE'})


# ─── Core analysis ───────────────────────────────────────────────────────────

def analyze_mutations(
    function_name: str,
    source_file: str,
    symbol_table: SymbolTable,
    scan_root: Path,
    follow_calls: bool = True,
    max_depth: int = 2,
) -> Dict:
    """Analyze what a function mutates.

    Args:
        function_name: name of the function to analyze
        source_file: absolute path to the file
        symbol_table: populated SymbolTable
        scan_root: scan root for relative paths
        follow_calls: if True, also analyze mutations in called functions (1 level deep)
        max_depth: how many levels of calls to follow

    Returns:
        {
            'function': str,
            'file': str,
            'mutations': [{'type': str, 'target': str, 'method': str,
                          'line': int, 'code': str, 'category': str}],
            'summary': {'state': int, 'db_write': int, 'api_call': int,
                       'cache': int, 'fs': int, 'read_only': int},
        }
    """
    # Load stack-aware registry for this project
    global _reg
    _reg = get_registry(scan_root)

    try:
        root_node, source_bytes = reparse_file(source_file)
    except Exception as e:
        return {'error': f'Could not parse {source_file}: {e}'}

    func_node = _find_function_node(root_node, source_bytes, function_name)
    if func_node is None:
        return {'error': f'Function "{function_name}" not found in {Path(source_file).name}'}

    source_lines = source_bytes.decode('utf8', errors='ignore').split('\n')

    def get_snippet(line_num):
        idx = line_num - 1
        return source_lines[idx].strip() if 0 <= idx < len(source_lines) else ''

    mutations = []
    seen = set()

    # Walk the function's AST for call_expression nodes
    _extract_mutations(func_node, source_bytes, source_lines, mutations, seen)

    # Optionally follow imported function calls
    if follow_calls and max_depth > 0:
        _follow_call_mutations(
            func_node, source_bytes, source_file,
            symbol_table, scan_root, mutations, seen,
            max_depth - 1,
        )

    # Deduplicate and sort
    mutations.sort(key=lambda m: m['line'])

    # Post-validate: confirm each mutation's key identifier appears in the
    # source snippet captured at extraction time (Bug #3 fix). m['code'] is
    # always taken from the file the mutation was found in — with
    # depth-following that is NOT necessarily source_file, so re-reading
    # source_lines here would validate cross-file mutations against the
    # wrong file and silently drop true positives.
    validated = []
    for m in mutations:
        snippet = m.get('code', '')
        if not snippet:
            validated.append(m)
            continue
        check_token = m['method'].split(' =')[0].split('(')[0] if m['method'] else m['target']
        if check_token and (check_token in snippet or m['target'] in snippet):
            validated.append(m)
        # else: silently drop fabricated mutations
    mutations = validated

    # Build summary from validated mutations (must be after post-validation)
    summary = {'state': 0, 'db_write': 0, 'api_call': 0, 'cache': 0, 'fs': 0, 'read_only': 0}
    for m in mutations:
        cat = m['category']
        if cat in summary:
            summary[cat] += 1

    rel_file = str(Path(source_file).relative_to(scan_root))

    return {
        'function': function_name,
        'file': rel_file,
        'mutations': mutations,
        'summary': summary,
    }


def _extract_mutations(node, source: bytes, source_lines: list,
                        mutations: list, seen: set):
    """Walk an AST node extracting mutation-causing calls and assignments."""

    if node.type == 'call_expression' and node.children:
        callee = node.children[0]
        line = node.start_point[0] + 1
        code = source_lines[line - 1].strip() if line <= len(source_lines) else ''

        if callee.type == 'identifier':
            name = _get_text(callee, source)
            _classify_direct_call(name, node, source, line, code, mutations, seen)

        elif callee.type == 'member_expression':
            parts = []
            _collect_member_parts(callee, source, parts)
            _classify_member_call(parts, node, source, line, code, mutations, seen)

    # Property assignments: obj.prop = value, this.prop = value (Bug #1/#2 fix)
    elif node.type == 'assignment_expression':
        _classify_assignment(node, source, source_lines, mutations, seen)

    for child in node.children:
        _extract_mutations(child, source, source_lines, mutations, seen)


def _classify_assignment(node, source: bytes, source_lines: list,
                          mutations: list, seen: set):
    """Detect property assignments as mutations: this.x = val, param.x = val."""
    lhs = None
    for child in node.children:
        if child.type == 'member_expression':
            lhs = child
            break
        elif child.type == '=':
            break

    if not lhs:
        return

    parts = []
    _collect_member_parts(lhs, source, parts)
    if len(parts) < 2:
        return

    line = node.start_point[0] + 1
    code = source_lines[line - 1].strip() if line <= len(source_lines) else ''
    full_name = '.'.join(parts)
    key = (line, full_name)
    if key in seen:
        return
    seen.add(key)

    mutations.append({
        'type': 'state',
        'target': parts[0],
        'method': f"{parts[-1]} = ...",
        'line': line,
        'code': code[:120],
        'category': 'state',
    })


def _classify_direct_call(name: str, node, source: bytes, line: int,
                           code: str, mutations: list, seen: set):
    """Classify a direct function call: fetch(), revalidatePath(), etc."""
    key = (line, name)
    if key in seen:
        return
    seen.add(key)

    # fetch() calls
    if name == 'fetch':
        url, method = _extract_fetch_details(node, source)
        if method in HTTP_WRITE_METHODS:
            mutations.append({
                'type': 'fetch',
                'target': url or '<dynamic>',
                'method': method,
                'line': line,
                'code': code[:120],
                'category': 'api_call' if _is_external_api(url) else 'db_write',
            })
        else:
            mutations.append({
                'type': 'fetch',
                'target': url or '<dynamic>',
                'method': method or 'GET',
                'line': line,
                'code': code[:120],
                'category': 'read_only',
            })

    # Cache mutations (revalidatePath, revalidateTag, etc.)
    elif _reg and _reg.is_cache_mutation(name):
        arg = _extract_first_string_arg(node, source)
        mutations.append({
            'type': 'cache',
            'target': arg or '<dynamic>',
            'method': name,
            'line': line,
            'code': code[:120],
            'category': 'cache',
        })


def _classify_member_call(parts: list, node, source: bytes, line: int,
                           code: str, mutations: list, seen: set):
    """Classify a member expression call: ctx.addField(), prisma.user.create(), etc."""
    full_name = '.'.join(parts)
    key = (line, full_name)
    if key in seen:
        return
    seen.add(key)

    method = parts[-1] if parts else ''
    obj = parts[0] if parts else ''

    # DB calls: prisma.model.method(), supabase.from('x').insert(), db.insert(), etc.
    # Classified via the canonical sink detector (shared with data_flow + security_audit).
    sink_info = classify_call(parts, _reg) if _reg else None
    if sink_info and sink_info['kind'] == 'db_write':
        mutations.append({
            'type': 'db',
            'target': sink_info['model'],
            'method': method,
            'line': line,
            'code': code[:120],
            'category': 'db_write',
        })
    elif sink_info and sink_info['kind'] == 'read_only' and sink_info['orm'] is not None:
        mutations.append({
            'type': 'db',
            'target': sink_info['model'],
            'method': method,
            'line': line,
            'code': code[:120],
            'category': 'read_only',
        })

    # Cookie mutations: cookies().set(), cookies().delete()
    elif 'cookies' in parts and method in (_reg.cookie_methods if _reg else {'set', 'delete'}):
        mutations.append({
            'type': 'cookie',
            'target': '',
            'method': f'cookies.{method}',
            'line': line,
            'code': code[:120],
            'category': 'state',
        })

    # fs/file system writes
    elif obj == 'fs' and method in ('writeFile', 'writeFileSync', 'mkdir', 'mkdirSync',
                                     'rm', 'rmSync', 'unlink', 'unlinkSync', 'rename',
                                     'renameSync', 'copyFile', 'copyFileSync'):
        mutations.append({
            'type': 'fs',
            'target': '',
            'method': f'fs.{method}',
            'line': line,
            'code': code[:120],
            'category': 'fs',
        })

    # State mutations: ctx.addField(), ctx.setLoadingStatus(), store.dispatch(), etc.
    elif _reg and _reg.is_state_mutation(method):
        mutations.append({
            'type': 'state',
            'target': obj,
            'method': method,
            'line': line,
            'code': code[:120],
            'category': 'state',
        })

    # setState pattern: setSomething() on any object (only if not already caught above)
    elif not (_reg and _reg.is_state_mutation(method)) and method.startswith('set') and len(method) > 3 and method[3].isupper():
        mutations.append({
            'type': 'state',
            'target': obj,
            'method': method,
            'line': line,
            'code': code[:120],
            'category': 'state',
        })

    # Event emissions: this.emit('event'), emitter.emit('event') (Bug #2 fix)
    elif method == 'emit' and len(parts) >= 2:
        arg = _extract_first_string_arg(node, source)
        mutations.append({
            'type': 'event',
            'target': obj,
            'method': f"emit('{arg}')" if arg else 'emit',
            'line': line,
            'code': code[:120],
            'category': 'state',
        })

    # Redis operations: redis.set(), redis.del(), redis.sadd(), etc. (Bug #1 fix)
    elif obj in ('redis', 'redisClient', 'redisConnection', 'redisEvictConnection',
                  'ioredis') or (len(parts) >= 2 and 'redis' in parts[0].lower()) \
            or (_reg and obj in _reg.custom_redis_client_names) \
            or (_reg and _reg.auto_cache_client_classes
                and obj in _reg.auto_cache_client_classes):
        _REDIS_WRITES = frozenset({
            'set', 'del', 'sadd', 'srem', 'hset', 'hdel', 'lpush', 'rpush',
            'zadd', 'zrem', 'incr', 'decr', 'expire', 'setex', 'psetex',
            'flushdb', 'flushall', 'rename', 'mset', 'append',
        })
        _REDIS_READS = frozenset({
            'get', 'hget', 'hgetall', 'smembers', 'sismember', 'lrange',
            'zrange', 'zscore', 'exists', 'ttl', 'keys', 'scan', 'mget',
        })
        if method in _REDIS_WRITES:
            mutations.append({
                'type': 'redis',
                'target': obj,
                'method': method,
                'line': line,
                'code': code[:120],
                'category': 'cache',
            })
        elif method in _REDIS_READS:
            mutations.append({
                'type': 'redis',
                'target': obj,
                'method': method,
                'line': line,
                'code': code[:120],
                'category': 'read_only',
            })

    # Queue operations: queue.add(), queue.addBulk() (Bug #1 fix) + ecosystem providers
    elif (method in ('add', 'addBulk', 'obliterate', 'drain') and (
            'queue' in obj.lower() or 'Queue' in obj
            or (_reg and obj in _reg.custom_queue_client_names))) \
         or (_reg and _reg.queue_provider_write_methods
             and method in _reg.queue_provider_write_methods
             and (any(h in obj.lower() for h in ('queue', 'job', 'worker', 'scheduler',
                                                  'task', 'agenda', 'boss', 'inngest', 'qstash'))
                  or obj in _reg.custom_queue_client_names)):
        mutations.append({
            'type': 'queue',
            'target': obj,
            'method': method,
            'line': line,
            'code': code[:120],
            'category': 'state',
        })

    # Custom queue patterns from stack.json (e.g. emailQueue.add, notificationQueue.add)
    elif _reg and _reg.custom_queue_patterns:
        call_text = f'{obj}.{method}('
        for pat in _reg.custom_queue_patterns:
            if pat.rstrip('(') in call_text:
                mutations.append({
                    'type': 'queue',
                    'target': obj,
                    'method': method,
                    'line': line,
                    'code': code[:120],
                    'category': 'state',
                })
                break

    # Custom event patterns from stack.json (e.g. eventBus.emit, pubsub.publish)
    elif _reg and _reg.custom_event_patterns:
        call_text = f'{obj}.{method}('
        for pat in _reg.custom_event_patterns:
            if pat.rstrip('(') in call_text:
                mutations.append({
                    'type': 'event',
                    'target': obj,
                    'method': method,
                    'line': line,
                    'code': code[:120],
                    'category': 'state',
                })
                break

    # console/logger — skip (not a mutation)
    # toast — skip (UI notification, not a data mutation)


# ─── Helpers ─────────────────────────────────────────────────────────────────

def _extract_fetch_details(node, source: bytes):
    """Extract URL and HTTP method from a fetch() call."""
    url = None
    method = None

    for child in node.children:
        if child.type == 'arguments':
            args = [c for c in child.children if c.is_named]

            # First arg: URL
            if args:
                first = args[0]
                if first.type == 'string':
                    url = _get_text(first, source).strip('"\'')
                elif first.type == 'template_string':
                    url = _get_text(first, source).strip('`')

            # Second arg: options object with method
            if len(args) >= 2 and args[1].type == 'object':
                for pair in args[1].children:
                    if pair.type == 'pair':
                        key_node = None
                        val_node = None
                        found_colon = False
                        for pc in pair.children:
                            if pc.type == 'property_identifier' and not found_colon:
                                key_node = pc
                            if pc.type == ':':
                                found_colon = True
                            elif found_colon and pc.type == 'string':
                                val_node = pc
                                break
                        if key_node and _get_text(key_node, source) == 'method' and val_node:
                            method = _get_text(val_node, source).strip('"\'')

    return url, method


def _extract_first_string_arg(node, source: bytes) -> Optional[str]:
    """Extract the first string argument from a call."""
    for child in node.children:
        if child.type == 'arguments':
            for arg in child.children:
                if arg.type == 'string':
                    return _get_text(arg, source).strip('"\'')
    return None


    # NOTE: _is_prisma_chain and _extract_prisma_model replaced by
    # SinkRegistry.is_db_chain() and SinkRegistry.extract_db_model()


def _is_external_api(url: Optional[str]) -> bool:
    """Heuristic: is this fetch URL an external API vs internal route?"""
    if not url:
        return False
    # Internal: starts with / or is a relative path
    if url.startswith('/') or url.startswith('./'):
        return False
    # External: starts with http
    if url.startswith('http://') or url.startswith('https://'):
        return True
    return False


def _follow_reexports(file: str, name: str, symbol_table: SymbolTable,
                       scan_root: Path) -> tuple:
    """Follow barrel re-export chains to find the actual definition file.

    Delegates to _follow_reexport_chain from call_graph which already handles
    this correctly (checks for re-export kind, verifies function body exists).
    Returns (resolved_file, name) — name is unchanged (re-exports keep the same name).
    """
    resolved = _follow_reexport_chain(file, name, symbol_table, scan_root)
    return (resolved if resolved else file, name)


def _follow_call_mutations(func_node, source: bytes, source_file: str,
                            symbol_table: SymbolTable, scan_root: Path,
                            mutations: list, seen: set, remaining_depth: int):
    """Follow imported function calls to detect mutations in called functions."""
    if remaining_depth < 0:
        return

    from .call_graph import _extract_calls_in_function, _resolve_call

    func_name = '<unknown>'
    # Try to get function name
    for child in func_node.children:
        if child.type == 'identifier':
            func_name = _get_text(child, source)
            break

    parent = func_node.parent
    if parent and parent.type == 'variable_declarator':
        for child in parent.children:
            if child.type == 'identifier':
                func_name = _get_text(child, source)
                break

    root = func_node
    while root.parent:
        root = root.parent

    calls = _extract_calls_in_function(root, source, func_name)

    for call_name, call_line, is_member, *_ in calls:
        resolve_name = call_name if '.' not in call_name else call_name.split('.')[-1]

        # Try local function first (same file, not exported)
        local_func = _find_function_node(root, source, resolve_name)
        if local_func and resolve_name != func_name:  # avoid self-recursion
            source_lines = source.decode('utf8', errors='ignore').split('\n')
            _extract_mutations(local_func, source, source_lines, mutations, seen)
            # Recurse deeper into the local function's calls
            if remaining_depth > 0:
                _follow_call_mutations(local_func, source, source_file,
                                       symbol_table, scan_root, mutations, seen,
                                       remaining_depth - 1)
            continue

        # Then try imported/exported resolution
        resolved = _resolve_call(resolve_name, source_file, symbol_table)
        if not resolved:
            if '.' in call_name:
                resolved = _resolve_call(call_name, source_file, symbol_table)
        if not resolved:
            continue

        resolved_file, resolved_name = resolved
        # Follow barrel re-export chains: if the resolved file only re-exports
        # the symbol (export { X } from './actual'), follow the chain to the
        # real definition file so we can inspect the function body.
        resolved_file, resolved_name = _follow_reexports(
            resolved_file, resolved_name, symbol_table, scan_root)
        try:
            r_root, r_source = reparse_file(resolved_file)
            r_lines = r_source.decode('utf8', errors='ignore').split('\n')
            r_func = _find_function_node(r_root, r_source, resolved_name)
            if r_func:
                _extract_mutations(r_func, r_source, r_lines, mutations, seen)
        except Exception:
            continue


# ─── Mutation pattern discovery ──────────────────────────────────────────────

# Packages that expose a Redis-compatible client
_REDIS_PACKAGES = frozenset({
    'redis', 'ioredis', '@upstash/redis', 'upstash-redis',
    '@vercel/kv', 'keyv', 'node-redis', 'redis-om',
    '@redis/client', 'handy-redis',
})

# Packages that expose a queue/job client
_QUEUE_PACKAGES = frozenset({
    'bullmq', 'bull', 'bee-queue', 'agenda', 'kue',
    'pg-boss', 'graphile-worker',
})

# Packages that expose an EventEmitter-like interface
_EVENT_PACKAGES = frozenset({
    'eventemitter3', 'eventemitter2', 'mitt', 'nanoevents',
    'tseep', 'tiny-emitter',
})

# DB client factory patterns — var assigned from these → custom DB client
_DB_FACTORY_RE = re.compile(
    r'(?:const|let|var)\s+(\w+)\s*=\s*'
    r'(?:new\s+PrismaClient\b|drizzle\s*\(|new\s+Sequelize\b|'
    r'createClient\s*\(\s*\)|knex\s*\(|new\s+Knex\b|'
    r'new\s+DataSource\b|TypeORM\.createConnection\b|'
    r'createPool\s*\(|mysql\.createPool\b|pg\.Pool\b)',
    re.IGNORECASE,
)

# Zustand / Redux state method extraction
_ZUSTAND_CREATE_RE = re.compile(r'\bcreate\s*\(.*?\bset\b', re.DOTALL)
_REDUX_SLICE_RE = re.compile(r'createSlice\s*\(\s*\{', re.DOTALL)
_REDUCER_KEY_RE = re.compile(r'^\s{4,}(\w+)\s*\(', re.MULTILINE)


def _is_npm_package_match(pkg: str, package_set: frozenset) -> bool:
    """
    Match a package import path against a set of known npm package names.
    Skips local imports (./  ../  @/) to avoid false positives from local modules
    whose path happens to end with the same segment as an npm package name.
    """
    # Never match local imports
    if pkg.startswith('./') or pkg.startswith('../') or pkg.startswith('@/'):
        return False
    # Exact match
    if pkg in package_set:
        return True
    # Scoped package exact match (@scope/name)
    # Only match if pkg is clearly an npm package (starts with letter, @scope, or digit)
    # and fully equals one of the package names
    return False


def discover_mutation_patterns(scan_root: Path, config_path: Optional[Path] = None) -> Dict:
    """
    Fast Python scan for stack.json mutation-related entries. Works for any JS/TS project.

    Discovers:
    - custom_redis_client_names: cache client vars imported under non-standard names
    - custom_db_client_names: DB client vars with non-standard names
    - custom_queue_client_names: queue instance vars with non-obvious names
    - custom_queue_patterns: queue method calls for named instances
    - custom_event_patterns: event emitter calls for named instances
    - custom_state_methods: Zustand/Redux action names
    """
    import json as _json

    # Load existing stack.json to avoid duplicates
    existing: Dict = {}
    stack_path = config_path or (scan_root / '.baseplain' / 'stack.json')
    if stack_path.exists():
        try:
            existing = _json.loads(stack_path.read_text(encoding='utf-8'))
        except Exception:
            pass
    # Flatten nested {"stack": {...}, "custom_*": [...]} format
    existing_flat = {**existing.get('stack', {})}
    for k, v in existing.items():
        if k != 'stack':
            existing_flat[k] = v

    ts_exts = ('.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs')
    # Hardcoded redis names already built in — no need to rediscover them
    _BUILTIN_REDIS = {'redis', 'redisClient', 'redisConnection', 'redisEvictConnection', 'ioredis'}
    _BUILTIN_QUEUE_MARKERS = {'queue', 'Queue'}  # anything with 'queue' in name already detected

    redis_clients: List[str] = list(existing_flat.get('custom_redis_client_names', []))
    db_clients: List[str] = list(existing_flat.get('custom_db_client_names', []))
    queue_clients: List[str] = list(existing_flat.get('custom_queue_client_names', []))
    queue_patterns: List[str] = list(existing_flat.get('custom_queue_patterns', []))
    event_patterns: List[str] = list(existing_flat.get('custom_event_patterns', []))
    state_methods: List[str] = list(existing_flat.get('custom_state_methods', []))

    _redis_seen = set(redis_clients) | _BUILTIN_REDIS
    _db_seen = set(db_clients)
    _queue_client_seen = set(queue_clients)
    _queue_pat_seen = set(queue_patterns)
    _event_pat_seen = set(event_patterns)
    _state_seen = set(state_methods)

    # Regex: import {name} from 'pkg' OR const name = require('pkg')
    _import_named_re = re.compile(
        r'import\s+\{([^}]+)\}\s+from\s+["\']([^"\']+)["\']'
    )
    _import_default_re = re.compile(
        r'import\s+(\w+)\s+from\s+["\']([^"\']+)["\']'
    )
    _require_re = re.compile(
        r'(?:const|let|var)\s+(?:\{([^}]+)\}|(\w+))\s*=\s*require\s*\(\s*["\']([^"\']+)["\']\s*\)'
    )
    # new Queue('name') or new Queue({ name })
    _queue_new_re = re.compile(
        r'(?:const|let|var)\s+(\w+)\s*=\s*new\s+(?:Queue|Worker)\s*\('
    )
    # new EventEmitter() or mitt() or createNanoEvents()
    _event_new_re = re.compile(
        r'(?:const|let|var)\s+(\w+)\s*=\s*(?:new\s+(?:EventEmitter|EventEmitter2|EventEmitter3)\s*\('
        r'|mitt\s*\(\s*\)|createNanoEvents\s*\(\s*\)|new\s+Emittery\s*\()',
    )
    # Redis/cache: const kv = new Redis() / Redis() / createClient() with redis import context
    _redis_new_re = re.compile(
        r'(?:const|let|var)\s+(\w+)\s*=\s*'
        r'(?:new\s+Redis\s*\(|Redis\s*\(\s*\)|createClient\s*\(\s*\)|upstash\s*\(\s*\)'
        r'|new\s+IORedis\s*\(|Ioredis\s*\()',
        re.IGNORECASE,
    )

    # Track which files import redis/queue/event packages
    files_with_redis_import: Set[str] = set()
    files_with_queue_import: Set[str] = set()

    # Pass 1: find files that import from relevant packages
    for fpath in scan_root.rglob('**/*'):
        if fpath.suffix not in ts_exts or not fpath.is_file():
            continue
        try:
            content = fpath.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            continue

        # Check for redis package imports
        for m in _import_named_re.finditer(content):
            pkg = m.group(2).strip().lower()
            if _is_npm_package_match(pkg, _REDIS_PACKAGES):
                files_with_redis_import.add(str(fpath))
                # Capture the imported names — but only non-type, non-uppercase
                for raw in re.split(r',', m.group(1)):
                    raw = raw.strip()
                    # Skip TypeScript type imports: "type Foo" or "type Foo as Bar"
                    if raw.startswith('type '):
                        continue
                    name = raw.split(' as ')[-1].strip()
                    if name and name not in _redis_seen and not name[0].isupper():
                        redis_clients.append(name)
                        _redis_seen.add(name)
        for m in _import_default_re.finditer(content):
            pkg = m.group(2).strip().lower()
            if _is_npm_package_match(pkg, _REDIS_PACKAGES):
                files_with_redis_import.add(str(fpath))
                name = m.group(1).strip()
                if name and name not in _redis_seen and not name[0].isupper():
                    redis_clients.append(name)
                    _redis_seen.add(name)

        # Check for queue package imports
        for m in _import_named_re.finditer(content):
            pkg = m.group(2).strip().lower()
            if _is_npm_package_match(pkg, _QUEUE_PACKAGES):
                files_with_queue_import.add(str(fpath))
        for m in _import_default_re.finditer(content):
            pkg = m.group(2).strip().lower()
            if _is_npm_package_match(pkg, _QUEUE_PACKAGES):
                files_with_queue_import.add(str(fpath))

    # Pass 2: scan all files for instantiation patterns
    for fpath in scan_root.rglob('**/*'):
        if fpath.suffix not in ts_exts or not fpath.is_file():
            continue
        try:
            content = fpath.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            continue
        fstr = str(fpath)

        # Redis instantiation: const kv = new Redis(...)
        if str(fpath) in files_with_redis_import or 'redis' in content.lower():
            for m in _redis_new_re.finditer(content):
                name = m.group(1)
                if name and name not in _redis_seen and not name[0].isupper():
                    redis_clients.append(name)
                    _redis_seen.add(name)

        # DB client instantiation
        for m in _DB_FACTORY_RE.finditer(content):
            name = m.group(1)
            if name and name not in _db_seen and not name[0].isupper():
                db_clients.append(name)
                _db_seen.add(name)

        # Queue instantiation: const emailQueue = new Queue(...)
        if fstr in files_with_queue_import or 'Queue' in content or 'bullmq' in content.lower():
            for m in _queue_new_re.finditer(content):
                name = m.group(1)
                if not name:
                    continue
                # Skip if name already covered by built-in detection (contains 'queue')
                if 'queue' in name.lower():
                    continue
                if name not in _queue_client_seen:
                    queue_clients.append(name)
                    _queue_client_seen.add(name)
                    pat = f"{name}.add("
                    if pat not in _queue_pat_seen:
                        queue_patterns.append(pat)
                        _queue_pat_seen.add(pat)

        # EventEmitter instantiation: const eventBus = new EventEmitter()
        for m in _event_new_re.finditer(content):
            name = m.group(1)
            if name and name != 'this':
                pat = f"{name}.emit("
                if pat not in _event_pat_seen:
                    event_patterns.append(pat)
                    _event_pat_seen.add(pat)

        # Zustand state methods: extract set functions from create() stores
        if 'create(' in content and ('set(' in content or 'set,' in content):
            # Heuristic: find function property names in zustand store that call set()
            store_method_re = re.compile(
                r'(?:^|\s)(\w+)\s*:\s*(?:async\s*)?\([^)]*\)\s*=>'
                r'(?:[^{]*\{[^}]*\bset\s*\(|\s*set\s*\()',
                re.MULTILINE,
            )
            for m in store_method_re.finditer(content):
                name = m.group(1)
                if (name not in _state_seen and
                        not name.startswith('_') and
                        len(name) > 2 and
                        name not in ('get', 'set', 'map', 'filter', 'find', 'then')):
                    state_methods.append(name)
                    _state_seen.add(name)

        # Redux createSlice: extract reducer keys as dispatchable action names
        if 'createSlice' in content:
            # Find reducers block and extract method names
            m_slice = _REDUX_SLICE_RE.search(content)
            if m_slice:
                # Find 'reducers:' key and extract its contents
                reducers_re = re.compile(r'reducers\s*:\s*\{([^}]{0,2000})\}', re.DOTALL)
                for m_red in reducers_re.finditer(content):
                    for m_key in _REDUCER_KEY_RE.finditer(m_red.group(1)):
                        name = m_key.group(1)
                        if (name not in _state_seen and
                                name not in ('get', 'set', 'prepare', 'reducer')):
                            state_methods.append(name)
                            _state_seen.add(name)

    # Filter out names that are already detected by built-in patterns
    builtin_db = {'prisma', 'tx', 'transaction', 'db', 'supabase', 'drizzle',
                  'repository', 'manager', 'connection', 'knex'}
    db_clients = [n for n in db_clients if n not in builtin_db]

    return {
        'custom_redis_client_names': sorted(set(redis_clients)),
        'custom_db_client_names': sorted(set(db_clients)),
        'custom_queue_client_names': sorted(set(queue_clients)),
        'custom_queue_patterns': sorted(set(queue_patterns)),
        'custom_event_patterns': sorted(set(event_patterns)),
        'custom_state_methods': sorted(set(state_methods)),
        'existing_config': stack_path.exists(),
    }


def format_mutation_discovery(result: Dict) -> str:
    """Format --mutations-discover output as copy-paste additions to stack.json."""
    lines = [
        f"\n{'═' * 60}",
        f"  MUTATIONS DISCOVER",
        f"{'═' * 60}",
    ]

    redis = result.get('custom_redis_client_names', [])
    db = result.get('custom_db_client_names', [])
    queue_clients = result.get('custom_queue_client_names', [])
    queue_pats = result.get('custom_queue_patterns', [])
    events = result.get('custom_event_patterns', [])
    state = result.get('custom_state_methods', [])

    total = len(redis) + len(db) + len(queue_clients) + len(events) + len(state)

    if total == 0:
        lines.append("\n  No new mutation patterns discovered.")
        lines.append("  Built-in ORM/cache/queue detection covers this project.")
        lines.append(f"  {'═' * 56}\n")
        return '\n'.join(lines) + '\n'

    lines.append(f"\n  Found {total} patterns to add to .baseplain/stack.json\n")

    if redis:
        lines.append(f"  {'─' * 56}")
        lines.append(f"  CACHE / REDIS CLIENTS ({len(redis)} found)")
        lines.append(f"  {'─' * 56}")
        lines.append("  Vars importing Redis/Upstash/Keyv under non-standard names.")
        lines.append("  Mutations will track .set()/.del()/.hset() etc. on these.\n")
        lines.append('  "custom_redis_client_names": [')
        for n in redis:
            lines.append(f'    "{n}",')
        lines.append('  ]')
        lines.append("")

    if db:
        lines.append(f"  {'─' * 56}")
        lines.append(f"  DB CLIENT ALIASES ({len(db)} found)")
        lines.append(f"  {'─' * 56}")
        lines.append("  DB client vars with non-standard names (wrapping Prisma/Drizzle/etc).")
        lines.append("  Mutations will track ORM write methods on these.\n")
        lines.append('  "custom_db_client_names": [')
        for n in db:
            lines.append(f'    "{n}",')
        lines.append('  ]')
        lines.append("")

    if queue_clients or queue_pats:
        lines.append(f"  {'─' * 56}")
        lines.append(f"  QUEUE INSTANCES ({len(queue_clients)} found)")
        lines.append(f"  {'─' * 56}")
        lines.append("  BullMQ/Queue instances with non-obvious names (not containing 'queue').")
        lines.append("  Mutations will track .add()/.addBulk() on these.\n")
        if queue_clients:
            lines.append('  "custom_queue_client_names": [')
            for n in queue_clients:
                lines.append(f'    "{n}",')
            lines.append('  ]')
        if queue_pats:
            lines.append('  "custom_queue_patterns": [')
            for p in queue_pats:
                lines.append(f'    "{p}",')
            lines.append('  ]')
        lines.append("")

    if events:
        lines.append(f"  {'─' * 56}")
        lines.append(f"  EVENT EMITTERS ({len(events)} found)")
        lines.append(f"  {'─' * 56}")
        lines.append("  EventEmitter instances detected from instantiation patterns.\n")
        lines.append('  "custom_event_patterns": [')
        for p in events:
            lines.append(f'    "{p}",')
        lines.append('  ]')
        lines.append("")

    if state:
        lines.append(f"  {'─' * 56}")
        lines.append(f"  STATE METHODS ({len(state)} found)")
        lines.append(f"  {'─' * 56}")
        lines.append("  Zustand store actions / Redux slice reducers callable as state mutations.\n")
        lines.append('  "custom_state_methods": [')
        for m in state:
            lines.append(f'    "{m}",')
        lines.append('  ]')
        lines.append("")

    lines.append(f"  {'─' * 56}")
    lines.append("  Merge the above into .baseplain/stack.json under the top-level object.")
    lines.append("  Re-run --mutations to verify new writes are detected.")
    lines.append(f"  {'═' * 56}\n")

    return '\n'.join(lines) + '\n'


# ─── Formatting ──────────────────────────────────────────────────────────────

def format_mutations(result: Dict) -> str:
    """Format mutation analysis results."""
    if result.get('error'):
        return f"\n  ⚠ {result['error']}\n"

    mutations = result['mutations']
    summary = result['summary']

    lines = [
        f"\n{'═' * 60}",
        f"  MUTATIONS: {result['function']} ({result['file']})",
        f"{'═' * 60}",
    ]

    # Summary line
    parts = []
    if summary['state']:
        parts.append(f"{summary['state']} state")
    if summary['db_write']:
        parts.append(f"{summary['db_write']} DB write")
    if summary['api_call']:
        parts.append(f"{summary['api_call']} API call")
    if summary['cache']:
        parts.append(f"{summary['cache']} cache")
    if summary['fs']:
        parts.append(f"{summary['fs']} filesystem")
    if summary['read_only']:
        parts.append(f"{summary['read_only']} read-only")

    if parts:
        lines.append(f"  Side effects: {', '.join(parts)}")
    else:
        lines.append(f"  Side effects: NONE (pure function)")
    lines.append("")

    # Group by category
    categories = [
        ('db_write', 'DATABASE WRITES'),
        ('api_call', 'EXTERNAL API CALLS'),
        ('state', 'STATE MUTATIONS'),
        ('cache', 'CACHE MUTATIONS'),
        ('fs', 'FILESYSTEM'),
        ('read_only', 'READ-ONLY CALLS'),
    ]

    for cat_key, cat_label in categories:
        cat_mutations = [m for m in mutations if m['category'] == cat_key]
        if not cat_mutations:
            continue

        lines.append(f"  {cat_label}:")
        for m in cat_mutations:
            target = m['target']
            method = m['method']

            if m['type'] == 'fetch':
                lines.append(f"    :{m['line']:<5} fetch({target}, {method})")
            elif m['type'] in ('prisma', 'db'):
                lines.append(f"    :{m['line']:<5} {target}.{method}()")
            elif m['type'] == 'redis':
                lines.append(f"    :{m['line']:<5} {target}.{method}()")
            elif m['type'] == 'queue':
                lines.append(f"    :{m['line']:<5} {target}.{method}()")
            elif m['type'] == 'event':
                lines.append(f"    :{m['line']:<5} {target}.{method}")
            elif m['type'] == 'state':
                lines.append(f"    :{m['line']:<5} {target}.{method}")
            elif m['type'] == 'cache':
                lines.append(f"    :{m['line']:<5} {method}({target})")
            elif m['type'] == 'cookie':
                lines.append(f"    :{m['line']:<5} {method}()")
            elif m['type'] == 'fs':
                lines.append(f"    :{m['line']:<5} {method}()")
            else:
                lines.append(f"    :{m['line']:<5} {m['code'][:80]}")
        lines.append("")

    lines.append(f"{'═' * 60}")
    return '\n'.join(lines) + '\n'
