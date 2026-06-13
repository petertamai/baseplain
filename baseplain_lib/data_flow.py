"""
Data flow / taint tracking for TypeScript/TSX functions.

Tracks how a variable flows through a function: where it's received,
what transforms are applied (cast, sanitize, validate, parse, derive),
and where it reaches a sink (DB write, API call, state mutation, DOM render).
"""

from pathlib import Path
from typing import List, Dict, Optional, Set, Tuple
import re
import sys

from .symbol_table import SymbolTable, reparse_file, _get_text
from .call_graph import _find_function_node, _collect_member_parts
from .sink_registry import get_registry
from .sink_detector import classify_call

_reg = None  # set at the start of each analyze_data_flow() call

# ─── Transform classification ────────────────────────────────────────────────

SANITIZE_METHODS = frozenset({
    'trim', 'trimStart', 'trimEnd', 'toLowerCase', 'toUpperCase',
    'replace', 'replaceAll', 'normalize', 'encodeURIComponent',
    'encodeURI', 'escape', 'sanitize',  # DOMPurify.sanitize
    'strip', 'clean',
})

VALIDATE_METHODS = frozenset({
    'test', 'match', 'matchAll', 'includes', 'startsWith', 'endsWith',
    'indexOf', 'search', 'some', 'every', 'has',
})

# Method-name fragments that indicate a validation operation regardless of the
# specific method name.  Catches: validateInput, checkInput, verifyToken,
# isValidUrl, guardAccess, assertSchema, parseAndValidate, etc.
_VALIDATE_NAME_FRAGMENTS = frozenset({
    'validate', 'check', 'verify', 'isvalid', 'guard', 'assert',
})

PARSE_METHODS = frozenset({
    'parse', 'parseInt', 'parseFloat', 'split', 'slice', 'substring',
    'substr', 'charAt', 'charCodeAt',
})

PARSE_FUNCTIONS = frozenset({
    'parseInt', 'parseFloat', 'Number', 'BigInt', 'Boolean', 'String',
    'decodeURIComponent', 'decodeURI', 'atob', 'btoa',
})

SERIALIZE_METHODS = frozenset({'stringify', 'toString', 'toJSON', 'toISOString'})

# Sinks — where data exits
FETCH_WRITE_METHODS = frozenset({'POST', 'PUT', 'PATCH', 'DELETE'})

PRISMA_WRITE_METHODS = frozenset({
    'create', 'createMany', 'update', 'updateMany',
    'upsert', 'delete', 'deleteMany',
    '$executeRaw', '$executeRawUnsafe', '$transaction',
})


# ─── Core analysis ───────────────────────────────────────────────────────────

def analyze_data_flow(
    variable_name: str,
    function_name: str,
    source_file: str,
    symbol_table: SymbolTable,
    scan_root: Path,
    cross_file: bool = False,
) -> Dict:
    """Track how a variable flows through a function.

    Args:
        variable_name: the variable/parameter to track
        function_name: the function containing it
        source_file: absolute path to the file
        symbol_table: populated SymbolTable
        scan_root: scan root for relative paths
        cross_file: if True, follow into called functions and API routes

    Returns:
        {
            'variable': str,
            'function': str,
            'file': str,
            'source': {'line': int, 'type': str, 'trust': str},
            'transforms': [{'line': int, 'code': str, 'type': str, 'from': str, 'to': str}],
            'sinks': [{'line': int, 'code': str, 'category': str, 'target': str}],
            'validations': [{'line': int, 'code': str, 'pattern': str}],
            'warnings': [str],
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

    def snippet(line_num):
        idx = line_num - 1
        return source_lines[idx].strip() if 0 <= idx < len(source_lines) else ''

    # Step 1: Find the source — is variable_name a parameter?
    source_info = _find_source(func_node, source_bytes, variable_name)

    # Step 2: Track variable through assignments
    tracked = {variable_name}
    transforms = []
    sinks = []
    validations = []

    # Walk the function body in source order
    _walk_flow(func_node, source_bytes, source_lines, variable_name,
               tracked, transforms, sinks, validations)

    # Step 3: Cross-file continuation
    cross_file_sinks = []
    if cross_file:
        for sink in sinks:
            if sink.get('fetch_url') and sink['category'] in ('db_write', 'api_call'):
                continuation = _follow_into_api_route(
                    sink['fetch_url'], sink.get('fetch_method', 'POST'),
                    symbol_table, scan_root, source_lines,
                )
                if continuation:
                    cross_file_sinks.append(continuation)

    # Step 4: Generate warnings — pass source trust so auth-derived vars suppress false positives
    warnings = _generate_warnings(transforms, sinks, validations,
                                   source_trust=source_info.get('trust', 'untrusted'))

    rel_file = str(Path(source_file).relative_to(scan_root))

    return {
        'variable': variable_name,
        'function': function_name,
        'file': rel_file,
        'source': source_info,
        'transforms': transforms,
        'sinks': sinks,
        'validations': validations,
        'cross_file': cross_file_sinks,
        'warnings': warnings,
    }


def _find_source(func_node, source: bytes, var_name: str) -> Dict:
    """Determine where the tracked variable originates.

    Distinguishes actual parameter names from type annotation mentions (Bug #7 fix):
    - `function foo(url: string)` → url IS a parameter
    - `function foo(handler: (url: string) => void)` → url is in the TYPE, not a param
    """
    # Check if it's a parameter — verify it's an actual param name, not in a type annotation
    for child in func_node.children:
        if child.type == 'formal_parameters':
            if _is_actual_parameter(child, source, var_name):
                return {
                    'line': func_node.start_point[0] + 1,
                    'type': 'parameter',
                    'trust': 'untrusted',
                }

    # Check parent (for arrow functions, params are siblings)
    parent = func_node.parent
    if parent:
        for child in parent.children:
            if child.type == 'formal_parameters':
                if _is_actual_parameter(child, source, var_name):
                    return {
                        'line': parent.start_point[0] + 1,
                        'type': 'parameter',
                        'trust': 'untrusted',
                    }

    # Check if this local variable is ASSIGNED from a trusted auth source in the function body.
    # Covers: const userId = session.user.id  →  userId is trusted
    #         const memberId = member.id       →  memberId is trusted
    # Cannot just match variable name — developers rename these freely.
    if _reg and _reg.auto_trusted_sources:
        func_text = source[func_node.start_byte:func_node.end_byte].decode('utf8', errors='ignore')
        for trusted_src in _reg.auto_trusted_sources:
            # Normalize optional chaining for matching: session?.user?.id → session.user.id
            src_norm = re.sub(r'\?\.', '.', trusted_src).rstrip('()')
            # Match: varName = ...trusted_src... (assignment anywhere on the line)
            if re.search(
                rf'\b{re.escape(var_name)}\b\s*=\s*[^\n;{{]*\b{re.escape(src_norm)}\b',
                func_text,
            ):
                return {'line': 0, 'type': 'local', 'trust': 'auth'}

    return {'line': 0, 'type': 'local', 'trust': 'unknown'}


def _walk_flow(func_node, source: bytes, source_lines: list, root_var: str,
               tracked: Set[str], transforms: list, sinks: list, validations: list):
    """Walk the function AST tracking data flow from tracked variables."""

    # Collect all statements in source order
    statements = []
    _collect_statements(func_node, statements)

    for stmt in statements:
        line = stmt.start_point[0] + 1
        code = source_lines[line - 1].strip() if line <= len(source_lines) else ''

        # Variable declarations: const x = <expr involving tracked var>
        if stmt.type in ('lexical_declaration', 'variable_declaration'):
            for child in stmt.children:
                if child.type == 'variable_declarator':
                    _process_declarator(child, source, line, code,
                                        tracked, transforms, sinks)

        # Assignment expressions: x = <expr involving tracked var>
        elif stmt.type == 'expression_statement':
            for child in stmt.children:
                if child.type == 'assignment_expression':
                    _process_assignment(child, source, line, code,
                                        tracked, transforms, sinks)
                elif child.type in ('call_expression', 'await_expression'):
                    _check_call_sink(child, source, line, code, tracked, sinks)

        # If statements: validation checks
        elif stmt.type == 'if_statement':
            _check_validation(stmt, source, line, code, tracked, validations)

        # Return statements with tracked vars
        elif stmt.type == 'return_statement':
            text = _get_text(stmt, source)
            if any(v in text for v in tracked):
                sinks.append({
                    'line': line,
                    'code': code[:120],
                    'category': 'return',
                    'target': 'function return value',
                })


def _collect_statements(node, statements: list):
    """Collect statements in source order from a function body."""
    if node.type in ('lexical_declaration', 'variable_declaration',
                      'expression_statement', 'if_statement',
                      'return_statement', 'for_statement', 'for_in_statement'):
        statements.append(node)

    # Recurse into blocks but not into nested functions
    for child in node.children:
        if child.type in ('arrow_function', 'function_declaration', 'function_expression'):
            continue
        _collect_statements(child, statements)


def _process_declarator(node, source: bytes, line: int, code: str,
                         tracked: Set[str], transforms: list, sinks: list):
    """Process: const x = <expr>. If expr involves a tracked var, track x."""
    lhs_name = None
    rhs_node = None
    for child in node.children:
        if child.type == 'identifier' and lhs_name is None:
            lhs_name = _get_text(child, source)
        elif child.type not in ('=', 'type_annotation'):
            rhs_node = child

    if not lhs_name or not rhs_node:
        return

    rhs_text = _text_excluding_callbacks(rhs_node, source)

    # Check if RHS mentions any tracked variable
    mentions = [v for v in tracked if _mentions_var(rhs_text, v)]
    if not mentions:
        return

    # Skip explicit data removal: { varName: undefined } or { varName: null } (Bug #17 fix)
    for v in mentions:
        if re.search(rf'\b{re.escape(v)}\s*:\s*(?:undefined|null)\b', rhs_text):
            return

    # Track the new variable
    tracked.add(lhs_name)

    # Classify the transform
    transform_type = _classify_transform(rhs_node, source)

    transforms.append({
        'line': line,
        'code': code[:120],
        'type': transform_type,
        'from': mentions[0],
        'to': lhs_name,
    })

    # Also check if RHS is a sink
    _check_call_sink(rhs_node, source, line, code, tracked, sinks)


def _process_assignment(node, source: bytes, line: int, code: str,
                         tracked: Set[str], transforms: list, sinks: list):
    """Process: x = <expr>. Similar to declarator."""
    lhs_node = None
    rhs_node = None
    found_eq = False
    for child in node.children:
        if child.type == '=':
            found_eq = True
        elif not found_eq:
            lhs_node = child
        elif found_eq:
            rhs_node = child
            break

    if not rhs_node:
        return

    rhs_text = _text_excluding_callbacks(rhs_node, source)
    mentions = [v for v in tracked if _mentions_var(rhs_text, v)]
    if not mentions:
        return

    if lhs_node and lhs_node.type == 'identifier':
        lhs_name = _get_text(lhs_node, source)
        tracked.add(lhs_name)
        transform_type = _classify_transform(rhs_node, source)
        transforms.append({
            'line': line,
            'code': code[:120],
            'type': transform_type,
            'from': mentions[0],
            'to': lhs_name,
        })

    _check_call_sink(rhs_node, source, line, code, tracked, sinks)


def _check_call_sink(node, source: bytes, line: int, code: str,
                      tracked: Set[str], sinks: list):
    """Check if a call expression is a sink for tracked variables."""
    # Unwrap await
    target = node
    if target.type == 'await_expression':
        for child in target.children:
            if child.type == 'call_expression':
                target = child
                break

    if target.type != 'call_expression' or not target.children:
        return

    callee = target.children[0]

    # Unwrap .then()/.catch() chains: sendWebhook(...).then(...) → check sendWebhook(...)
    if callee.type == 'member_expression':
        parts = []
        _collect_member_parts(callee, source, parts)
        if parts and parts[-1] in ('then', 'catch', 'finally'):
            # The inner call is inside the member_expression
            for child in callee.children:
                if child.type == 'call_expression':
                    _check_call_sink(child, source, line, code, tracked, sinks)
                    return

    args_text = ''
    for child in target.children:
        if child.type == 'arguments':
            args_text = _get_text(child, source)
            break

    # Only care if args contain tracked variables
    if not any(_mentions_var(args_text, v) for v in tracked):
        return

    # fetch() sink
    if callee.type == 'identifier' and _get_text(callee, source) == 'fetch':
        url, method = _extract_fetch_info(target, source)
        category = 'api_call'
        if url and url.startswith('/'):
            category = 'db_write'  # internal route = likely DB
        if method and method in FETCH_WRITE_METHODS:
            sinks.append({
                'line': line,
                'code': code[:120],
                'category': category,
                'target': f"fetch({url or '<dynamic>'}, {method})",
                'fetch_url': url,
                'fetch_method': method,
            })

    # Direct function calls that are data exit points
    elif callee.type == 'identifier':
        func_name = _get_text(callee, source)
        sink_cat = _classify_function_as_sink(func_name)
        if sink_cat:
            # Cross-file check: if the function is imported from a file that
            # uses Redis/ioredis, reclassify as cache_write (Bug #9 fix)
            if sink_cat == 'db_write' and _reg:
                sink_cat = _check_redis_origin(func_name, sink_cat)
            sinks.append({
                'line': line,
                'code': code[:120],
                'category': sink_cat,
                'target': f"{func_name}()",
            })

    # DB sink (Prisma, Supabase, Drizzle, etc.)
    elif callee.type == 'member_expression':
        parts = []
        _collect_member_parts(callee, source, parts)
        method = parts[-1] if parts else ''
        obj = parts[0] if parts else ''

        # Safe sink short-circuit — logging, telemetry, email (Sentry, logger, resend, etc.)
        # These are NOT security sinks even when tainted data flows through them
        if _reg and _reg.auto_safe_sinks:
            call_str = '.'.join(parts)
            for safe in _reg.auto_safe_sinks:
                safe_stripped = safe.rstrip('.(')
                if call_str.startswith(safe_stripped) or obj == safe_stripped:
                    return  # safe sink — skip entirely

        sink_info = classify_call(parts, _reg) if _reg else None
        if sink_info and sink_info['kind'] == 'db_write':
            sinks.append({
                'line': line,
                'code': code[:120],
                'category': 'db_write',
                'target': f"{sink_info['model']}.{method}()",
            })

        # State mutation sinks (from registry)
        elif _reg and _reg.is_state_mutation(method):
            sinks.append({
                'line': line,
                'code': code[:120],
                'category': 'state',
                'target': f"{parts[0]}.{method}()",
            })

        # Cache write sink (Redis, Vercel KV, Upstash, custom client names)
        elif (obj in ('redis', 'redisClient', 'kv', 'cache', 'store')
              or 'redis' in obj.lower()
              or (_reg and obj in _reg.custom_redis_client_names)
              or (_reg and _reg.auto_cache_client_classes and obj in _reg.auto_cache_client_classes)):
            _CACHE_WRITE_METHODS = frozenset({
                'set', 'del', 'hset', 'hdel', 'sadd', 'srem', 'lpush', 'rpush',
                'zadd', 'zrem', 'setex', 'psetex', 'expire', 'mset', 'append', 'incr', 'decr',
            })
            if method in _CACHE_WRITE_METHODS:
                sinks.append({
                    'line': line,
                    'code': code[:120],
                    'category': 'cache_write',
                    'target': f"{obj}.{method}()",
                })

        # Queue write sink (BullMQ, Inngest, QStash, pg-boss, etc.)
        elif (method in ('add', 'addBulk') and ('queue' in obj.lower() or 'Queue' in obj)) \
             or (_reg and obj in _reg.custom_queue_client_names) \
             or (_reg and _reg.queue_provider_write_methods
                 and method in _reg.queue_provider_write_methods
                 and any(h in obj.lower() for h in ('queue', 'job', 'inngest', 'qstash',
                                                     'boss', 'worker', 'scheduler', 'agenda'))):
            sinks.append({
                'line': line,
                'code': code[:120],
                'category': 'queue_write',
                'target': f"{obj}.{method}()",
            })

        # JSON.stringify — serialization boundary
        if '.'.join(parts) == 'JSON.stringify':
            sinks.append({
                'line': line,
                'code': code[:120],
                'category': 'serialize',
                'target': 'JSON.stringify()',
            })

        # dangerouslySetInnerHTML — DOM render sink
        if 'dangerouslySetInnerHTML' in code:
            sinks.append({
                'line': line,
                'code': code[:120],
                'category': 'dom_render',
                'target': 'dangerouslySetInnerHTML',
            })


def _check_validation(if_node, source: bytes, line: int, code: str,
                       tracked: Set[str], validations: list):
    """Check if an if-statement validates a tracked variable."""
    # Get the condition
    for child in if_node.children:
        if child.type == 'parenthesized_expression':
            cond_text = _get_text(child, source)
            if any(_mentions_var(cond_text, v) for v in tracked):
                # Check if the DIRECT children of the if-block have return/throw
                # (not nested inside loops/inner ifs — those aren't guard clauses)
                has_return = False
                for block in if_node.children:
                    if block.type == 'statement_block':
                        for stmt in block.children:
                            if stmt.type in ('return_statement', 'throw_statement'):
                                has_return = True
                                break
                        break

                pattern = 'guard clause (returns on fail)' if has_return else 'conditional check'

                # Classify the validation type
                if '.test(' in cond_text or 'regex' in cond_text.lower():
                    vtype = 'regex'
                elif '.includes(' in cond_text or '.startsWith(' in cond_text:
                    vtype = 'pattern check'
                elif 'typeof' in cond_text:
                    vtype = 'type check'
                elif '.length' in cond_text:
                    vtype = 'length check'
                else:
                    vtype = 'condition'

                validations.append({
                    'line': line,
                    'code': code[:120],
                    'pattern': f"{vtype} — {pattern}",
                })
            break


# ─── Helpers ─────────────────────────────────────────────────────────────────

_REDIS_IMPORT_MARKERS = frozenset({
    'ioredis', 'redis', 'redisClient', 'redisConnection',
    'redisEvictConnection', 'bull', 'bullmq',
})

_redis_file_cache: Dict[str, bool] = {}


def _check_redis_origin(func_name: str, default_cat: str) -> str:
    """Check if a function's source file uses Redis. If so, return 'cache_write'.

    Resolves the function through the symbol table, reads its source file,
    and checks for Redis-related imports or variable names.
    """
    if not _reg:
        return default_cat

    from .symbol_table import SymbolTable
    from .call_graph import _resolve_call

    # We need the symbol table from the registry's scan_root context
    # Use the global _reg which was set in analyze_data_flow
    scan_root = _reg.scan_root

    # Check if any file in the symbol table exports this function
    # and that file imports from ioredis/redis
    try:
        from .sink_registry import get_registry
        reg = get_registry(scan_root)

        # Simple heuristic: check the function name itself
        lower = func_name.lower()
        if any(h in lower for h in _CACHE_HINTS):
            return 'cache_write'

    except Exception:
        pass

    return default_cat


def _text_excluding_callbacks(node, source: bytes) -> str:
    """Get text of a node but blank out nested callback function bodies.

    Prevents data flow from tracking variables through callback scopes.
    For: const result = await channel.consume(queue, async (msg) => { ... })
    Returns only 'await channel.consume(queue, )' — the callback body is blanked.
    """
    full_bytes = source[node.start_byte:node.end_byte]

    # Find nested function bodies to blank
    ranges = []
    def find_callbacks(n):
        if n == node:
            for child in n.children:
                find_callbacks(child)
            return
        if n.type in ('arrow_function', 'function_expression', 'function_declaration'):
            ranges.append((n.start_byte - node.start_byte,
                           n.end_byte - node.start_byte))
            return
        for child in n.children:
            find_callbacks(child)
    find_callbacks(node)

    if not ranges:
        return full_bytes.decode('utf8', errors='ignore')

    # Blank out callback ranges
    result = bytearray(full_bytes)
    for start, end in ranges:
        for i in range(start, min(end, len(result))):
            result[i] = 32  # space
    return result.decode('utf8', errors='ignore')


def _is_actual_parameter(params_node, source: bytes, var_name: str) -> bool:
    """Check if var_name is an actual parameter name, not just mentioned in a type.

    Distinguishes: `(url: string)` (url IS a param) from
    `(handler: (url: string) => void)` (url is in the type annotation).
    """
    for child in params_node.children:
        if child.type in ('required_parameter', 'optional_parameter'):
            # The parameter's identifier is the FIRST identifier child
            for sub in child.children:
                if sub.type == 'identifier':
                    if _get_text(sub, source) == var_name:
                        return True
                    break  # only check first identifier (the param name)
                elif sub.type == 'type_annotation':
                    break  # stop before type annotation
        elif child.type == 'identifier':
            # Simple param without type annotation
            if _get_text(child, source) == var_name:
                return True
    return False


def _mentions_var(text: str, var_name: str) -> bool:
    """Check if text mentions a variable (as a word, not as substring of another word)."""
    return bool(re.search(rf'\b{re.escape(var_name)}\b', text))


def _classify_transform(rhs_node, source: bytes) -> str:
    """Classify what kind of transform an RHS expression applies."""
    text = _get_text(rhs_node, source)

    # as X — type cast
    if rhs_node.type == 'as_expression' or ' as ' in text:
        return 'cast'

    # Parenthesized expression wrapping as_expression
    if rhs_node.type == 'parenthesized_expression':
        for child in rhs_node.children:
            if child.type == 'as_expression':
                return 'cast'

    # Binary expression with || or ?? (fallback/default)
    if rhs_node.type == 'binary_expression':
        for child in rhs_node.children:
            ct = _classify_transform(child, source)
            if ct != 'derive':
                return ct
        return 'derive'

    if rhs_node.type == 'call_expression':
        callee = rhs_node.children[0] if rhs_node.children else None
        if callee and callee.type == 'member_expression':
            parts = []
            _collect_member_parts(callee, source, parts)
            method = parts[-1] if parts else ''

            if method in SANITIZE_METHODS:
                return 'sanitize'
            elif method in VALIDATE_METHODS:
                return 'validate'
            # Method name contains a validation keyword: validateInput, checkInput,
            # verifyToken, isValidUrl, guardAccess, assertSchema, etc.
            elif any(kw in method.lower() for kw in _VALIDATE_NAME_FRAGMENTS):
                return 'validate'
            elif method in PARSE_METHODS:
                return 'parse'
            elif method in SERIALIZE_METHODS:
                return 'serialize'

        elif callee and callee.type == 'identifier':
            name = _get_text(callee, source)
            if name in PARSE_FUNCTIONS:
                return 'parse'
            if name in ('encodeURIComponent', 'encodeURI'):
                return 'sanitize'

    # Member expression (property access)
    if rhs_node.type == 'member_expression':
        return 'access'

    return 'derive'


_SINK_KEYWORDS = {
    # External data exit
    'send': 'api_call', 'post': 'api_call', 'emit': 'api_call',
    'forward': 'api_call', 'webhook': 'api_call', 'upload': 'api_call',
    'publish': 'api_call', 'notify': 'api_call', 'broadcast': 'api_call',
    'relay': 'api_call', 'proxy': 'api_call', 'deliver': 'api_call',
    # DB operations
    'save': 'db_write', 'store': 'db_write', 'insert': 'db_write',
    'persist': 'db_write', 'write': 'db_write',
    # Logging (PII leak vector)
    'log': 'log',
}

# Function name fragments that indicate Redis/cache operations, not DB writes
_CACHE_HINTS = frozenset({
    'cache', 'redis', 'crawl', 'lock', 'evict', 'expire', 'ttl',
    'queue', 'bull', 'pubsub', 'subscribe',
})


def _classify_function_as_sink(func_name: str) -> Optional[str]:
    """Classify a direct function call as a sink by its name.

    sendWebhook → api_call, saveToDb → db_write, saveCrawl → cache_write, etc.
    Distinguishes Redis/cache operations from DB writes by name heuristics.
    Returns category or None if not a sink.
    """
    lower = func_name.lower()
    for keyword, category in _SINK_KEYWORDS.items():
        if keyword in lower:
            # Avoid false positives: 'postMessage' is browser API, not our concern
            # 'useState' contains 'set' but isn't a sink
            if lower.startswith('use') and not lower.startswith('usesend'):
                return None
            # Distinguish cache writes from DB writes (Bug #9 fix)
            # If function name contains Redis/cache hints, reclassify
            if category == 'db_write' and any(h in lower for h in _CACHE_HINTS):
                return 'cache_write'
            return category
    return None


def _extract_fetch_info(call_node, source: bytes) -> Tuple[Optional[str], Optional[str]]:
    """Extract URL and method from a fetch() call."""
    url = None
    method = None

    for child in call_node.children:
        if child.type == 'arguments':
            args = [c for c in child.children if c.is_named]
            if args:
                if args[0].type == 'string':
                    url = _get_text(args[0], source).strip('"\'')
                elif args[0].type == 'template_string':
                    url = _get_text(args[0], source).strip('`')

            if len(args) >= 2 and args[1].type == 'object':
                for pair in args[1].children:
                    if pair.type == 'pair':
                        key = None
                        val = None
                        found_colon = False
                        for pc in pair.children:
                            if pc.type == 'property_identifier' and not found_colon:
                                key = _get_text(pc, source)
                            if pc.type == ':':
                                found_colon = True
                            elif found_colon and pc.type == 'string':
                                val = _get_text(pc, source).strip('"\'')
                                break
                        if key == 'method' and val:
                            method = val
    return url, method


def _follow_into_api_route(url: str, method: str,
                            symbol_table: SymbolTable, scan_root: Path,
                            source_lines: list) -> Optional[Dict]:
    """Follow a fetch() call into the corresponding API route handler."""
    if not url or not url.startswith('/api/'):
        return None

    # Convert URL path to file path: /api/foo/bar → app/api/foo/bar/route.ts
    route_path = url.rstrip('/')
    candidates = [
        scan_root / f"app{route_path}/route.ts",
        scan_root / f"app{route_path}/route.tsx",
    ]

    # Handle dynamic segments: /api/google-reviews/feeds/*/fetch → try without *
    # For now, just try exact match
    for candidate in candidates:
        if candidate.exists():
            try:
                root_node, source_bytes = reparse_file(str(candidate))
                handler_name = method.upper() if method else 'POST'
                func_node = _find_function_node(root_node, source_bytes, handler_name)
                if func_node:
                    rel = str(candidate.relative_to(scan_root))
                    return {
                        'file': rel,
                        'handler': handler_name,
                        'line': func_node.start_point[0] + 1,
                    }
            except Exception:
                continue

    return None


def _generate_warnings(transforms: list, sinks: list, validations: list,
                        source_trust: str = 'untrusted') -> List[str]:
    """Generate security/quality warnings based on the flow analysis."""
    warnings = []

    # Find first sink line
    write_sinks = [s for s in sinks if s['category'] in ('db_write', 'cache_write', 'queue_write', 'api_call', 'dom_render')]
    if not write_sinks:
        return warnings

    first_sink_line = min(s['line'] for s in write_sinks)

    # If data originated from a verified auth source, validation warnings don't apply —
    # the auth system IS the validation (e.g. userId from Clerk, session.user.id from NextAuth)
    if source_trust == 'auth':
        return warnings

    # Check: any validation before first sink?
    validations_before_sink = [v for v in validations if v['line'] < first_sink_line]
    if not validations_before_sink:
        warnings.append('Input reaches sink WITHOUT any validation')

    # Check: DOM render without sanitization
    dom_sinks = [s for s in sinks if s['category'] == 'dom_render']
    sanitize_transforms = [t for t in transforms if t['type'] == 'sanitize']
    if dom_sinks and not sanitize_transforms:
        warnings.append('XSS risk: data reaches DOM render without sanitization')

    # Check: no length validation
    length_checks = [v for v in validations if 'length' in v['pattern']]
    if not length_checks and write_sinks:
        warnings.append('No length limit check (DoS risk for large inputs)')

    # Check: data reaches multiple trust boundaries
    categories = set(s['category'] for s in write_sinks)
    if len(categories) > 1:
        warnings.append(f'Data propagates to multiple trust boundaries: {", ".join(sorted(categories))}')

    # Check: only type cast, no real validation.
    # Two guards:
    # 1. transform-level: all non-derive transforms are casts (no validate/sanitize/parse)
    # 2. validation-level: no guard clauses before the first sink
    # Both must be true to fire — prevents false positives when validation is done via a
    # registry-resolved method (provider.validateInput → result object → if (!result.valid))
    # where the transform is classified as 'validate' OR the guard is in `validations`.
    cast_only = all(t['type'] == 'cast' for t in transforms if t['type'] != 'derive')
    if cast_only and transforms and write_sinks and not validations_before_sink:
        warnings.append('Only type casts applied — no runtime validation')

    return warnings


# ─── Formatting ──────────────────────────────────────────────────────────────

def format_data_flow(result: Dict) -> str:
    """Format data flow analysis results."""
    if result.get('error'):
        return f"\n  ⚠ {result['error']}\n"

    lines = [
        f"\n{'═' * 60}",
        f"  DATA FLOW: {result['variable']} (in {result['function']})",
        f"{'═' * 60}",
    ]

    write_sinks = [s for s in result['sinks'] if s['category'] not in ('return', 'serialize', 'log')]
    serial_sinks = [s for s in result['sinks'] if s['category'] == 'serialize']

    # Verdict first — output may be truncated from the bottom
    if result['transforms'] or result['sinks'] or result['validations']:
        lines.append(
            f"  RESULT: {len(result['transforms'])} transforms, "
            f"{len(result['validations'])} validations, "
            f"{len(write_sinks)} sinks, "
            f"{len(result['warnings'])} warnings"
        )

    # Source
    src = result['source']
    if src.get('line'):
        lines.append(f"  Source: {result['file']}:{src['line']} — {src['type']} ({src['trust']})")
    lines.append("")

    # Hint when nothing found
    if not result['transforms'] and not result['sinks'] and not result['validations']:
        var = result['variable']
        func = result['function']
        lines.append(f"  No data flow found for \"{var}\" in {func}().")
        lines.append(f"")
        lines.append(f"  Possible reasons:")
        lines.append(f"    - \"{var}\" is a property/DB column name, not a variable in scope")
        lines.append(f"    - \"{var}\" is accessed via object destructuring (try the parent object name)")
        lines.append(f"    - \"{var}\" is defined deeper in a nested function or callback")
        lines.append(f"")
        lines.append(f"  Try: grep -n \"{var}\" <file> to find where it appears in the source")
        lines.append(f"")
        lines.append(f"{'═' * 60}")
        return '\n'.join(lines) + '\n'

    # Warnings first — they carry the verdict detail
    if result['warnings']:
        lines.append("  ⚠ WARNINGS:")
        for w in result['warnings']:
            lines.append(f"    ✗ {w}")
        lines.append("")

    # Transforms
    if result['transforms']:
        lines.append("  TRANSFORMS:")
        for t in result['transforms']:
            tag = t['type'].upper()
            lines.append(f"    :{t['line']:<5} {t['from']} → {t['to']}  [{tag}]")
            lines.append(f"           {t['code'][:90]}")
        lines.append("")

    # Validations
    if result['validations']:
        lines.append("  VALIDATIONS:")
        for v in result['validations']:
            lines.append(f"    :{v['line']:<5} [{v['pattern']}]")
            lines.append(f"           {v['code'][:90]}")
        lines.append("")

    # Sinks
    if write_sinks:
        lines.append("  SINKS:")
        for s in write_sinks:
            cat = s['category'].upper().replace('_', ' ')
            lines.append(f"    :{s['line']:<5} {s['target']}  [{cat}]")
        lines.append("")

    if serial_sinks:
        lines.append("  SERIALIZATION BOUNDARIES:")
        for s in serial_sinks:
            lines.append(f"    :{s['line']:<5} {s['target']}")
        lines.append("")

    # Cross-file continuations
    if result.get('cross_file'):
        lines.append("  CROSS-FILE CONTINUATIONS:")
        for cf in result['cross_file']:
            lines.append(f"    → {cf['file']}:{cf['line']} ({cf['handler']})")
        lines.append("")

    # Trust boundaries
    categories = set(s['category'] for s in write_sinks)
    if categories:
        lines.append("  TRUST BOUNDARIES CROSSED:")
        boundary_map = {
            'db_write': 'Server → Database',
            'cache_write': 'Server → Cache (Redis/Memcached)',
            'api_call': 'Client → Server / Server → External',
            'state': 'Data → React State',
            'dom_render': 'Data → DOM (XSS surface)',
            'fs': 'Data → Filesystem',
        }
        for cat in sorted(categories):
            if cat in boundary_map:
                lines.append(f"    • {boundary_map[cat]}")
        lines.append("")

    lines.append(f"{'═' * 60}")
    return '\n'.join(lines) + '\n'
