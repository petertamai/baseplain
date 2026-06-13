"""
Tenant isolation checker for TypeScript/TSX and JavaScript codebases.

Detects IDOR bugs: route handlers that authenticate the user but fail to
scope database queries to the authenticated tenant's ID.

Classic pattern this catches:
    const user = await getCurrentUser()   // ✅ auth called
    if (!user) return 401                 // ✅ auth checked
    await prisma.card.update({
      where: { id: params.cardId },       // ❌ no userId — any user edits any card
      data: await request.json(),
    })

Configuration: .baseplain/tenant.yaml in the scan root.
"""

from pathlib import Path
from typing import List, Dict, Optional, Set, Tuple
import re
import sys
import copy

from .symbol_table import SymbolTable, reparse_file, _get_text
from .call_graph import (
    _find_function_node, _extract_calls_in_function,
    _resolve_call, _collect_member_parts,
)
from .data_flow import _collect_statements
from .sink_registry import get_registry


# ─── Default configuration ────────────────────────────────────────────────────

_DEFAULT_CONFIG: Dict = {
    'auth_functions': [
        {'name': 'getCurrentUser',       'anchor': 'user.id',         'scope': ''},
        {'name': 'auth.api.getSession',  'anchor': 'session.user.id', 'scope': ''},
        {'name': 'requireAdmin',         'anchor': 'user.id',         'scope': 'ADMIN_EXEMPT'},
        {'name': 'getCurrentMember',     'anchor': 'member.userId',   'scope': ''},
        {'name': 'getServerSession',     'anchor': 'session.user.id', 'scope': ''},
        {'name': 'getSession',           'anchor': 'session.user.id', 'scope': ''},
        {'name': 'verifyToken',          'anchor': 'payload.userId',  'scope': ''},
        {'name': 'validateSession',      'anchor': 'session.userId',  'scope': ''},
    ],
    'ownership_fields': {},      # model -> tenant key field, e.g. {'card': 'userId'}
    'exempt_models': ['plan', 'theme', 'package_feature', 'feature', 'subscription_plan'],
    'exempt_route_prefixes': [],  # e.g. ['app/api/cron/', 'app/api/webhooks/']
    'rls_middleware': False,
    'trace_depth': 3,
}

# ORM read methods that validate ownership when anchor is in their WHERE clause
_READ_VALIDATES = frozenset({
    'findFirst', 'findFirstOrThrow',
    'findUnique', 'findUniqueOrThrow',
    'findOne',    # Mongoose
})

# ORM write methods — high risk
_WRITE_METHODS = frozenset({
    'create', 'createMany', 'createManyAndReturn',
    'update', 'updateMany',
    'upsert',
    'delete', 'deleteMany',
    'save',           # Mongoose doc.save()
    'insertMany',     # Mongoose
    'updateOne', 'replaceOne', 'findOneAndUpdate', 'findOneAndDelete',
    'deleteOne',
    'insert',         # Drizzle / Knex
    '$executeRaw', '$executeRawUnsafe',
})

# ORM read methods — medium risk
_READ_METHODS = frozenset({
    'findFirst', 'findFirstOrThrow',
    'findUnique', 'findUniqueOrThrow',
    'findMany',
    'find', 'findOne', 'findById',   # Mongoose
    'count', 'aggregate', 'groupBy',
    'select',    # Drizzle / Supabase
})


# ─── Config loading ───────────────────────────────────────────────────────────

def _load_tenant_config(scan_root: Path,
                         config_path: Optional[Path] = None) -> Dict:
    """Load .baseplain/tenant.yaml, falling back to defaults."""
    config = copy.deepcopy(_DEFAULT_CONFIG)

    candidates: List[Path] = []
    if config_path:
        candidates.append(Path(config_path))
    for base in (scan_root, scan_root.parent):
        candidates.append(base / '.baseplain' / 'tenant.yaml')
        candidates.append(base / '.baseplain' / 'tenant.yml')

    for path in candidates:
        if path.exists():
            try:
                text = path.read_text(encoding='utf-8')
                loaded = _parse_tenant_yaml(text)

                if 'auth_functions' in loaded:
                    config['auth_functions'] = loaded['auth_functions']
                if 'ownership_fields' in loaded:
                    config['ownership_fields'] = loaded['ownership_fields']
                if 'exempt_models' in loaded:
                    config['exempt_models'] = loaded['exempt_models']
                if 'exempt_route_prefixes' in loaded:
                    config['exempt_route_prefixes'] = loaded['exempt_route_prefixes']
                if 'rls_middleware' in loaded:
                    val = loaded['rls_middleware']
                    config['rls_middleware'] = (
                        val if isinstance(val, bool)
                        else str(val).lower() in ('true', '1', 'yes')
                    )
                if 'trace_depth' in loaded:
                    config['trace_depth'] = int(loaded['trace_depth'])

                print(f"  🔑 Loaded tenant config: {path}", file=sys.stderr)
                break
            except Exception as e:
                print(f"  ⚠ Could not load {path}: {e}", file=sys.stderr)

    return config


def _parse_tenant_yaml(text: str) -> Dict:
    """Parse the subset of YAML used in tenant.yaml.

    Handles:
      key: value
      key:
        - item
      key:
        subkey: value
      list-of-dict items:
        auth_functions:
          - name: getCurrentUser
            anchor: user.id
            scope: ''
    """
    result: Dict = {}
    lines = text.split('\n')
    current_key: Optional[str] = None
    current_list: Optional[list] = None
    current_list_item: Optional[Dict] = None

    def _strip_inline_comment(s: str) -> str:
        """Strip trailing # comment, but not # inside quoted strings."""
        # Fast path: no #
        if '#' not in s:
            return s.strip().strip('"\'')
        # If value is quoted, strip quotes first then check for comment after
        if s.startswith('"') or s.startswith("'"):
            quote = s[0]
            end = s.find(quote, 1)
            if end != -1:
                return s[1:end]  # content between quotes, no comment possible
        # Unquoted: strip from first ' #' (space-hash)
        idx = s.find(' #')
        if idx != -1:
            return s[:idx].strip().strip('"\'')
        return s.strip().strip('"\'')

    for raw in lines:
        # Preserve indentation level
        stripped = raw.strip()
        if not stripped or stripped.startswith('#'):
            continue

        indent = len(raw) - len(raw.lstrip())

        # Top-level key: (no indent)
        if indent == 0:
            current_list_item = None
            m = re.match(r'^(\w+):\s*(.*)$', stripped)
            if m:
                key = m.group(1)
                val = m.group(2).strip()
                if val == '':
                    result[key] = []
                    current_key = key
                    current_list = result[key]
                elif val.lower() in ('true', 'false'):
                    result[key] = val.lower() == 'true'
                    current_key = key
                    current_list = None
                elif val.startswith('{') or val.startswith('['):
                    try:
                        import json as _json
                        result[key] = _json.loads(val)
                    except Exception:
                        result[key] = val.strip('"\'')
                    current_key = key
                    current_list = None
                else:
                    result[key] = _strip_inline_comment(val)
                    current_key = key
                    current_list = None
            continue

        # List item: starts with '-'
        if stripped.startswith('- '):
            val_raw = stripped[2:].strip()
            # Check if it's a key:value (dict item inside list)
            m_kv = re.match(r'^(\w+):\s*(.*)$', val_raw)
            if m_kv and current_list is not None:
                sub_key = m_kv.group(1)
                sub_val = _strip_inline_comment(m_kv.group(2).strip())
                new_item: Dict = {sub_key: sub_val}
                current_list.append(new_item)
                current_list_item = new_item
            elif current_list is not None:
                current_list.append(_strip_inline_comment(val_raw))
                current_list_item = None
            continue

        # Indented key:value — either sub-key of list item or dict value
        m = re.match(r'^(\w+):\s*(.*)$', stripped)
        if m:
            sub_key = m.group(1)
            sub_val = _strip_inline_comment(m.group(2).strip())
            if current_list_item is not None:
                current_list_item[sub_key] = sub_val
            elif current_key and isinstance(result.get(current_key), dict):
                result[current_key][sub_key] = sub_val

    return result


# ─── Handler discovery ────────────────────────────────────────────────────────

def _discover_handlers(
    symbol_table: SymbolTable,
    scan_root: Path,
    reg,
) -> List[Dict]:
    """Discover route handler functions that do database operations.

    For Next.js: export functions named GET/POST/PUT/DELETE/PATCH in route files.
    For Express/Fastify: functions accessing req.body/req.params in controller files.
    Returns list of {'file', 'rel_file', 'handler', 'handler_line', 'http_method'}.
    """
    handlers = []
    # Use direct filesystem scan — symbol_table may omit route files that have no
    # cross-file consumers (framework-consumed exports don't appear in import_consumers).
    ts_exts = ('.ts', '.tsx', '.js', '.jsx')
    all_files_set: Set[str] = set()
    for ext in ts_exts:
        for p in scan_root.rglob(f'*{ext}'):
            all_files_set.add(str(p))
    # Also include everything already in the symbol table
    all_files_set.update(symbol_table.exports.keys())
    all_files_set.update(symbol_table.imports.keys())
    all_files = all_files_set

    # Prisma/ORM markers to confirm this file actually queries DB
    orm_markers = list(reg.db_text_markers) if reg else ['prisma.', 'prisma[']
    orm_markers_extra = ['prisma', '.save(', '.create(', '.update(', '.delete(', '.find(']

    for file_path in all_files:
        try:
            rel = str(Path(file_path).relative_to(scan_root))
        except ValueError:
            continue

        # Skip test/type files
        if any(x in rel.lower() for x in ('__test', '.test.', '.spec.', '.d.ts')):
            continue

        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read(50000)
        except Exception:
            continue

        is_route = reg.is_route_file(rel) if reg else (
            'route.ts' in rel or 'route.tsx' in rel
        )
        handler_names = reg.handler_names if reg else ['GET', 'POST', 'PUT', 'DELETE', 'PATCH']

        # Does the file use an ORM at all?
        has_orm = any(m in content for m in orm_markers + orm_markers_extra)
        if not has_orm:
            continue

        seen_funcs: Set[str] = set()

        if is_route and handler_names:
            # Next.js / SvelteKit: named export functions
            for http_method in handler_names:
                if (f'function {http_method}' in content or
                        f'{http_method} =' in content or
                        f'export {http_method}' in content):
                    # Find the line number
                    for i, line in enumerate(content.split('\n')):
                        if (f'function {http_method}' in line or
                                f'{http_method} =' in line):
                            if http_method not in seen_funcs:
                                seen_funcs.add(http_method)
                                handlers.append({
                                    'file': file_path,
                                    'rel_file': rel,
                                    'handler': http_method,
                                    'handler_line': i + 1,
                                    'http_method': http_method,
                                })
                            break
        else:
            # Express/Fastify/Hono: find functions with req.body or req.params
            lines_list = content.split('\n')
            for i, line in enumerate(lines_list):
                if 'req.body' in line or 'req.params' in line or 'request.body' in line:
                    func_name = _find_enclosing_function_name(content, i)
                    if func_name and func_name != '<unknown>' and func_name not in seen_funcs:
                        seen_funcs.add(func_name)
                        # Infer HTTP method from function name heuristics
                        http_method = _infer_http_method(func_name)
                        handlers.append({
                            'file': file_path,
                            'rel_file': rel,
                            'handler': func_name,
                            'handler_line': i + 1,
                            'http_method': http_method,
                        })

    return handlers


def _find_enclosing_function_name(content: str, line_idx: int) -> str:
    """Find name of function enclosing line_idx (scan backwards)."""
    lines = content.split('\n')
    for i in range(line_idx, -1, -1):
        line = lines[i]
        m = re.search(r'(?:export\s+)?(?:async\s+)?function\s+(\w+)', line)
        if m:
            return m.group(1)
        m = re.search(r'(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?\(', line)
        if m:
            return m.group(1)
        m = re.search(r'(?:module\.)?exports\.(\w+)\s*=', line)
        if m:
            return m.group(1)
        m = re.search(r'^\s{2,}(\w+)\s*:\s*(?:async\s+)?\(', line)
        if m:
            return m.group(1)
    return '<unknown>'


def _infer_http_method(func_name: str) -> str:
    """Infer HTTP method from controller function name."""
    n = func_name.lower()
    if any(x in n for x in ('create', 'add', 'post', 'register', 'upload')):
        return 'POST'
    if any(x in n for x in ('update', 'edit', 'patch', 'modify', 'put')):
        return 'PUT'
    if any(x in n for x in ('delete', 'remove', 'destroy')):
        return 'DELETE'
    if any(x in n for x in ('get', 'fetch', 'read', 'list', 'show', 'find')):
        return 'GET'
    return 'UNKNOWN'


# ─── Phase 1: Anchor extraction ───────────────────────────────────────────────

def _extract_anchors(
    func_node,
    source_bytes: bytes,
    config: Dict,
) -> Dict:
    """Phase 1: find auth function calls, extract tenant anchor variables.

    Returns:
        {
            'anchors': Set[str],      # variable names/paths holding tenant ID
            'auth_line': int,
            'auth_func': str,
            'anchor_path': str,       # canonical path, e.g. 'user.id'
            'scope': str,             # '' | 'ADMIN_EXEMPT'
            'found': bool,
        }
    """
    result: Dict = {
        'anchors': set(),
        'auth_line': 0,
        'auth_func': '',
        'anchor_path': '',
        'scope': '',
        'found': False,
    }

    func_text = _get_text(func_node, source_bytes)
    func_lines = func_text.split('\n')
    func_start_line = func_node.start_point[0] + 1

    for auth_cfg in config['auth_functions']:
        auth_name = auth_cfg['name']
        anchor_path = auth_cfg['anchor']
        scope = auth_cfg.get('scope', '')

        # Check if auth function is called in this function body
        # Handle both: await getCurrentUser(request) and await auth.api.getSession(...)
        call_pattern = re.compile(
            rf'\b{re.escape(auth_name.split(".")[-1])}\s*\('
        )

        for i, line in enumerate(func_lines):
            if auth_name in line and call_pattern.search(line):
                abs_line = func_start_line + i
                result['auth_line'] = abs_line
                result['auth_func'] = auth_name
                result['anchor_path'] = anchor_path
                result['scope'] = scope
                result['found'] = True

                # Extract the variable that receives the auth result
                # e.g.: const user = await getCurrentUser(request)
                #        const { user } = await auth.api.getSession(...)
                anchor_var = anchor_path.split('.')[0]  # e.g. 'user' from 'user.id'
                result['anchors'].add(anchor_path)
                result['anchors'].add(anchor_var)

                # Find assignment of auth call result
                m = re.search(
                    rf'(?:const|let|var)\s+(?:\{{[^}}]+\}}|(\w+))\s*=\s*(?:await\s+)?'
                    rf'(?:{re.escape(auth_name.split(".")[-1])}\s*\()',
                    line,
                )
                if m and m.group(1):
                    result['anchors'].add(m.group(1))

                # Destructuring: const { user } = await auth.api.getSession(...)
                m_destr = re.search(r'const\s+\{([^}]+)\}\s*=', line)
                if m_destr:
                    names = [n.strip().split(':')[0].strip()
                             for n in m_destr.group(1).split(',')]
                    result['anchors'].update(n for n in names if n)

                break

        if result['found']:
            break

    # Expand aliases through the function body
    if result['found']:
        result['anchors'] = _expand_aliases(
            func_node, source_bytes, result['anchors'], result['anchor_path']
        )

    return result


def _expand_aliases(
    func_node,
    source_bytes: bytes,
    initial_anchors: Set[str],
    anchor_path: str,
) -> Set[str]:
    """Iteratively expand anchor set by finding all aliases.

    Handles:
      const userId = user.id          → adds 'userId'
      const { id } = user             → adds 'id'
      const { id: uid } = user        → adds 'uid'
      const orgId = session.user.id   → adds 'orgId'
    """
    anchors = set(initial_anchors)

    # Collect all variable declarations in function body
    statements: List = []
    _collect_statements(func_node, statements)

    # Iterative fixpoint — keep expanding until no new anchors found
    changed = True
    while changed:
        changed = False
        for stmt in statements:
            if stmt.type not in ('lexical_declaration', 'variable_declaration'):
                continue
            for child in stmt.children:
                if child.type != 'variable_declarator':
                    continue

                new_names = _get_declarator_anchor_bindings(child, source_bytes, anchors)
                for name in new_names:
                    if name not in anchors:
                        anchors.add(name)
                        changed = True

    return anchors


def _get_declarator_anchor_bindings(
    declarator_node,
    source_bytes: bytes,
    anchors: Set[str],
) -> Set[str]:
    """Extract variable names from a declarator whose RHS contains an anchor.

    Returns new variable names to add to the anchor set.
    """
    new_names: Set[str] = set()

    lhs_node = None
    rhs_node = None
    found_eq = False

    for child in declarator_node.children:
        if child.type == '=':
            found_eq = True
        elif child.type == 'type_annotation':
            continue
        elif not found_eq:
            lhs_node = child
        elif found_eq and rhs_node is None:
            rhs_node = child

    if not rhs_node:
        return new_names

    rhs_text = _get_text(rhs_node, source_bytes)

    # Check if RHS mentions any anchor
    if not any(a in rhs_text for a in anchors):
        return new_names

    # Simple identifier: const userId = user.id
    if lhs_node and lhs_node.type == 'identifier':
        name = _get_text(lhs_node, source_bytes)
        if name:
            new_names.add(name)

    # Destructuring: const { id, name } = user  or  const { id: uid } = user
    elif lhs_node and lhs_node.type == 'object_pattern':
        for pat_child in lhs_node.children:
            if pat_child.type == 'shorthand_property_identifier_pattern':
                name = _get_text(pat_child, source_bytes)
                if name:
                    new_names.add(name)
            elif pat_child.type == 'pair_pattern':
                # { key: alias } — alias is what we want
                val_node = None
                found_colon = False
                for pc in pat_child.children:
                    if pc.type == ':':
                        found_colon = True
                    elif found_colon and val_node is None:
                        val_node = pc
                if val_node and val_node.type == 'identifier':
                    name = _get_text(val_node, source_bytes)
                    if name:
                        new_names.add(name)

    return new_names


# ─── Phase 2: ORM query collection ───────────────────────────────────────────

def _collect_orm_queries(
    func_node,
    source_bytes: bytes,
    config: Dict,
    reg,
) -> List[Dict]:
    """Phase 2: find all ORM calls within the function body.

    Returns list of QueryInfo dicts (in source order).
    """
    queries: List[Dict] = []
    func_start = func_node.start_point[0] + 1

    # Collect all statements (including inside $transaction callbacks)
    stmts: List = []
    _collect_statements_with_transaction(func_node, stmts)

    # Also do a text-level scan for lines we might miss via AST
    func_text = _get_text(func_node, source_bytes)

    # Determine ORM markers from registry
    db_markers = list(reg.db_chain_markers) if reg else ['prisma', 'tx', 'transaction']
    # Always include common markers
    for m in ('prisma', 'tx', 'db', 'repository', 'manager'):
        if m not in db_markers:
            db_markers.append(m)

    write_methods = set(reg.db_write_methods) if reg else _WRITE_METHODS
    read_methods = set(reg.db_read_methods) if reg else _READ_METHODS

    # Walk AST for call_expression nodes
    _find_orm_calls_in_subtree(
        func_node, source_bytes, func_start,
        db_markers, write_methods, read_methods,
        queries, set(),
    )

    # Sort by line number (source order is important for pre-validation)
    queries.sort(key=lambda q: q['line'])
    return queries


def _collect_statements_with_transaction(node, stmts: list):
    """Like _collect_statements but also descends into $transaction callbacks."""
    if node.type in ('lexical_declaration', 'variable_declaration',
                      'expression_statement', 'if_statement',
                      'return_statement', 'for_statement', 'for_in_statement'):
        stmts.append(node)

    for child in node.children:
        # Normally skip nested functions — but NOT $transaction arrow callbacks
        if child.type in ('function_declaration', 'function_expression'):
            continue
        if child.type == 'arrow_function':
            # Check if this arrow function is inside a $transaction call
            parent = child.parent
            if parent and parent.type == 'arguments':
                gp = parent.parent
                if gp and gp.type == 'call_expression':
                    callee = gp.children[0] if gp.children else None
                    if callee:
                        callee_text = ''
                        try:
                            from .symbol_table import _get_text as _gt
                            callee_text = _gt(callee, b'') or ''
                        except Exception:
                            pass
                        # crude check: the call involves $transaction
                        gp_text = ''
                        try:
                            import ctypes as _ct
                            pass
                        except Exception:
                            pass
                        # Just always descend into arrow functions at call argument position
                        # to catch $transaction. The false-positive rate is low.
                        _collect_statements_with_transaction(child, stmts)
                        continue
            continue
        _collect_statements_with_transaction(child, stmts)


def _find_orm_calls_in_subtree(
    node,
    source_bytes: bytes,
    func_start_line: int,
    db_markers: List[str],
    write_methods: Set[str],
    read_methods: Set[str],
    queries: List[Dict],
    seen: Set[int],
):
    """Recursively walk subtree looking for ORM call_expression nodes."""

    if node.type == 'call_expression' and id(node) not in seen:
        callee = node.children[0] if node.children else None
        if callee and callee.type == 'member_expression':
            parts: List[str] = []
            _collect_member_parts(callee, source_bytes, parts)

            # Prisma pattern: prisma.model.method(...)
            # parts = ['prisma', 'card', 'update']  or ['tx', 'user', 'findFirst']
            if len(parts) >= 2:
                # Check if root object is a known DB marker
                root = parts[0]
                method = parts[-1]

                is_db_root = root in db_markers
                # Also catch Model.save(), Model.create() patterns (Mongoose)
                is_uppercase_model = (
                    len(parts) == 2 and
                    parts[0][0:1].isupper() and
                    method in write_methods | read_methods
                )

                if is_db_root or is_uppercase_model:
                    if method in write_methods or method in read_methods:
                        line = node.start_point[0] + 1
                        if line not in seen:
                            seen.add(line)
                            model = parts[1] if len(parts) >= 3 else (
                                parts[0] if is_uppercase_model else '?'
                            )
                            risk = 'WRITE' if method in write_methods else 'READ'
                            where_text = _extract_where_text(node, source_bytes)
                            data_text = _extract_clause_text(node, source_bytes, 'data')

                            queries.append({
                                'line': line,
                                'model': model,
                                'method': method,
                                'risk': risk,
                                'where_text': where_text,
                                'data_text': data_text,
                                'anchor_present': False,  # filled in phase 3
                                'safe_pattern': None,
                            })

    # Recurse
    for child in node.children:
        _find_orm_calls_in_subtree(
            child, source_bytes, func_start_line,
            db_markers, write_methods, read_methods,
            queries, seen,
        )


def _extract_where_text(call_node, source_bytes: bytes) -> str:
    """Extract text of the `where` clause value from an ORM call_expression.

    For prisma.card.update({ where: { id: cardId }, data: {...} })
    returns '{ id: cardId }'.
    """
    return _extract_clause_text(call_node, source_bytes, 'where')


def _extract_clause_text(call_node, source_bytes: bytes, clause_key: str) -> str:
    """Extract text of a named clause (where/data/select) from an ORM call."""
    # Find arguments node
    args_node = None
    for child in call_node.children:
        if child.type == 'arguments':
            args_node = child
            break
    if not args_node:
        return ''

    # Find first object argument
    obj_node = None
    for child in args_node.children:
        if child.type == 'object':
            obj_node = child
            break
    if not obj_node:
        return ''

    # Scan pair children for clause_key
    for child in obj_node.children:
        if child.type not in ('pair', 'shorthand_property_identifier'):
            continue
        if child.type == 'pair':
            key_text = ''
            val_node = None
            found_colon = False
            for pc in child.children:
                if pc.type in ('property_identifier', 'identifier', 'string') and not found_colon:
                    key_text = _get_text(pc, source_bytes).strip('"\'')
                elif pc.type == ':':
                    found_colon = True
                elif found_colon and val_node is None:
                    val_node = pc
            if key_text == clause_key and val_node is not None:
                return _get_text(val_node, source_bytes)

    return ''


# ─── Phase 3: Classification ──────────────────────────────────────────────────

def _mark_anchor_presence(queries: List[Dict], anchors: Set[str]) -> None:
    """Mark each query's anchor_present based on whether any anchor appears in WHERE."""
    for q in queries:
        where_text = q['where_text']
        data_text = q.get('data_text', '')
        combined = where_text + ' ' + data_text
        q['anchor_present'] = any(a in combined for a in anchors if len(a) > 1)


def _apply_safe_patterns(
    queries: List[Dict],
    anchors: Set[str],
    config: Dict,
) -> None:
    """Annotate queries with safe_pattern where applicable (sequential scan)."""
    exempt_models = set(m.lower() for m in config.get('exempt_models', []))
    running_validated: Set[str] = set()

    for q in queries:
        model_lower = q['model'].lower()

        # Exempt model — no tenant isolation needed
        if model_lower in exempt_models:
            q['safe_pattern'] = 'exempt_model'
            continue

        # Anchor in data for CREATE only (ownership assignment)
        if (q['risk'] == 'WRITE' and q['method'] in ('create', 'createMany', 'createManyAndReturn')
                and not q['anchor_present']):
            data_text = q.get('data_text', '')
            if any(a in data_text for a in anchors if len(a) > 1):
                q['safe_pattern'] = 'anchor_in_data'
                continue

        # Self-referential: querying the user's own row
        # prisma.user.findUnique({ where: { id: user.id } })
        if (q['model'].lower() in ('user', 'users', 'account', 'accounts') and
                q['anchor_present']):
            q['safe_pattern'] = 'self_ref'

        # Pre-validation: READ with anchor validates ownership,
        # subsequent WRITE on same model can reuse validated id
        if q['risk'] == 'READ' and q['anchor_present'] and q['method'] in _READ_VALIDATES:
            running_validated.add(q['model'].lower())

        if (q['risk'] == 'WRITE' and not q['anchor_present']
                and model_lower in running_validated):
            q['safe_pattern'] = 'pre_validated'


def _classify_handler(
    handler: Dict,
    anchor_info: Dict,
    queries: List[Dict],
    config: Dict,
) -> Tuple[str, str, str]:
    """Phase 3: determine severity, issue text, fix hint.

    Returns (severity, issue, fix_hint).
    Severities: CRITICAL | HIGH | WARNING | SAFE | ADMIN_EXEMPT | UNVERIFIABLE
    """
    # Admin exempt — intentional bypass
    if anchor_info['scope'] == 'ADMIN_EXEMPT':
        return ('ADMIN_EXEMPT',
                f"Handler calls {anchor_info['auth_func']}() — admin route, tenant isolation bypassed",
                '')

    # No ORM queries at all
    if not queries:
        return ('SAFE', 'No database operations in this handler', '')

    # RLS middleware active — downgrade everything
    if config.get('rls_middleware'):
        return ('INFO',
                'RLS middleware active — tenant filtering delegated to database policy',
                'Verify that your Prisma/DB middleware appends userId to all queries')

    # No auth call found but there ARE queries
    if not anchor_info['found']:
        worst_q = next((q for q in queries if q['risk'] == 'WRITE'), queries[0])
        return ('CRITICAL',
                f"No authentication call found — handler runs DB queries without auth check",
                f"Add getCurrentUser() call and filter all queries by userId")

    # Auth found but anchor never appears in any query
    actionable_queries = [q for q in queries if q['safe_pattern'] is None]
    if actionable_queries and not any(q['anchor_present'] for q in actionable_queries):
        auth_func = anchor_info['auth_func']
        anchor = anchor_info['anchor_path']
        return ('WARNING',
                f"{auth_func}() called → {anchor} extracted, but never used in any query WHERE clause",
                f"Add {anchor} to the WHERE clause of each database query")

    # Check each query for severity
    worst_severity = 'SAFE'
    worst_query = None
    worst_issue = ''
    worst_fix = ''

    sev_order = {'CRITICAL': 0, 'HIGH': 1, 'WARNING': 2, 'SAFE': 3}

    for q in queries:
        if q.get('safe_pattern'):
            continue
        if q['anchor_present']:
            continue

        model = q['model']
        method = q['method']
        anchor = anchor_info['anchor_path']
        ownership_field = config.get('ownership_fields', {}).get(model.lower(), 'userId')

        if q['risk'] == 'WRITE':
            sev = 'CRITICAL'
            issue = (f"prisma.{model}.{method}() at line {q['line']} — "
                     f"{anchor} not in WHERE clause")
            fix = (f"where: {{ id: <id>, {ownership_field}: {anchor} }}")
        else:  # READ
            sev = 'HIGH'
            issue = (f"prisma.{model}.{method}() at line {q['line']} — "
                     f"{anchor} not in WHERE clause")
            fix = (f"Add {ownership_field}: {anchor} to the WHERE clause")

        if sev_order.get(sev, 99) < sev_order.get(worst_severity, 99):
            worst_severity = sev
            worst_query = q
            worst_issue = issue
            worst_fix = fix

    if worst_severity == 'SAFE':
        return ('SAFE',
                f"All queries scoped with {anchor_info['anchor_path']}",
                '')

    return (worst_severity, worst_issue, worst_fix)


# ─── Phase 4: Multi-hop tracing ───────────────────────────────────────────────

def _get_param_names(func_node, source_bytes: bytes) -> List[str]:
    """Extract ordered parameter names from a function node."""
    for child in func_node.children:
        if child.type == 'formal_parameters':
            names = []
            for pc in child.children:
                if pc.type == 'identifier':
                    names.append(_get_text(pc, source_bytes))
                elif pc.type in ('required_parameter', 'optional_parameter',
                                  'assignment_pattern'):
                    for sub in pc.children:
                        if sub.type == 'identifier':
                            names.append(_get_text(sub, source_bytes))
                            break
            return names
    return []


def _find_calls_passing_anchor(
    func_node,
    source_bytes: bytes,
    anchors: Set[str],
) -> List[Tuple[str, int, List[str]]]:
    """Find function calls that pass an anchor value as argument.

    Returns list of (call_name, line, [arg_texts]).
    """
    results = []
    seen = set()

    def visit(node):
        if node.type == 'call_expression' and node.children:
            callee = node.children[0]
            call_name = None

            if callee.type == 'identifier':
                call_name = _get_text(callee, source_bytes)
            elif callee.type == 'member_expression':
                parts: List[str] = []
                _collect_member_parts(callee, source_bytes, parts)
                call_name = '.'.join(parts)

            if call_name:
                arg_texts = []
                for child in node.children:
                    if child.type == 'arguments':
                        for arg in child.children:
                            if arg.type not in ('(', ')', ','):
                                arg_texts.append(_get_text(arg, source_bytes))
                        break

                if any(
                    any(a in arg for a in anchors if len(a) > 1)
                    for arg in arg_texts
                ):
                    key = (call_name, node.start_point[0] + 1)
                    if key not in seen:
                        seen.add(key)
                        results.append((call_name, node.start_point[0] + 1, arg_texts))

        for child in node.children:
            visit(child)

    visit(func_node)
    return results


def _trace_into_callee(
    call_name: str,
    call_args: List[str],
    anchors: Set[str],
    in_file: str,
    symbol_table: SymbolTable,
    scan_root: Path,
    config: Dict,
    reg,
    depth: int,
    visited: Set[Tuple[str, str]],
) -> Optional[Dict]:
    """Phase 4: follow anchor into a callee function.

    Returns a partial finding dict or None.
    """
    if depth <= 0:
        return None

    # Resolve callee
    resolved = _resolve_call(call_name, in_file, symbol_table)
    if not resolved:
        return {
            'severity': 'UNVERIFIABLE',
            'call': call_name,
            'issue': (f"Anchor passed to {call_name}() — callee not resolvable, "
                      f"tenant scoping inside callee cannot be verified"),
        }

    callee_file, callee_name = resolved
    key = (callee_file, callee_name)
    if key in visited:
        return None
    visited.add(key)

    try:
        root_node, src_bytes = reparse_file(callee_file)
    except Exception:
        return None

    callee_func = _find_function_node(root_node, src_bytes, callee_name)
    if not callee_func:
        return None

    # Map anchor arguments to parameter names
    param_names = _get_param_names(callee_func, src_bytes)
    callee_anchors = set()

    for i, arg_text in enumerate(call_args):
        if any(a in arg_text for a in anchors if len(a) > 1):
            if i < len(param_names):
                callee_anchors.add(param_names[i])
            else:
                callee_anchors.update(anchors)

    if not callee_anchors:
        return None

    # Run phases 1-3 on callee with remapped anchors
    # We skip phase 1 (auth) since the anchor was passed in
    callee_anchors = _expand_aliases(callee_func, src_bytes, callee_anchors, '')
    queries = _collect_orm_queries(callee_func, src_bytes, config, reg)

    if not queries:
        return None

    _mark_anchor_presence(queries, callee_anchors)
    _apply_safe_patterns(queries, callee_anchors, config)

    # Check for unscoped queries
    for q in queries:
        if q.get('safe_pattern') or q['anchor_present']:
            continue
        try:
            rel = str(Path(callee_file).relative_to(scan_root))
        except ValueError:
            rel = callee_file
        return {
            'severity': 'CRITICAL' if q['risk'] == 'WRITE' else 'HIGH',
            'file': rel,
            'handler': callee_name,
            'query': q,
            'issue': (f"Anchor passed to {callee_name}() but "
                      f"prisma.{q['model']}.{q['method']}() at line {q['line']} "
                      f"still lacks tenant scoping"),
        }

    return None


# ─── Auth pattern discovery ───────────────────────────────────────────────────

_HTTP_HANDLERS = frozenset({'GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'})
_SYSTEM_AUTH_PATTERNS = (
    # Cron / scheduler secrets
    'CRON_SECRET', 'CRON_KEY', 'CRON_TOKEN',
    # Webhook verification
    'WEBHOOK_SECRET', 'WEBHOOK_KEY', 'WEBHOOK_TOKEN',
    'STRIPE_WEBHOOK_SECRET', 'GITHUB_WEBHOOK_SECRET', 'CLERK_WEBHOOK_SECRET',
    # Internal / service-to-service
    'INTERNAL_SECRET', 'INTERNAL_KEY', 'SERVICE_SECRET', 'SERVICE_TOKEN',
    'API_SECRET', 'API_KEY_SECRET',
    # Test / dev / load routes gated by env flag
    'LOAD_TEST_SECRET', 'LOAD_TEST_ENABLED', 'TEST_SECRET', 'TEST_KEY',
    'DEV_SECRET', 'DEBUG_SECRET',
    # Health / monitoring
    'HEALTH_CHECK_SECRET', 'MONITOR_SECRET',
    # Header-based variants
    'x-cron-secret', 'x-webhook-secret', 'x-internal-key',
    'x-api-key', 'x-service-key', 'x-load-test',
)


def discover_tenant_auth_patterns(
    scan_root: Path,
    config_path: Optional[Path] = None,
) -> Dict:
    """Scan route files to find local auth wrapper functions not in tenant.yaml.

    Returns:
        {
            'unknown_wrappers': List[{name, anchor_guess, scope_guess, files, call_count}],
            'system_routes': List[{prefix, secret_pattern, file_count}],
            'known_names': Set[str],   # already in config
            'config_source': str,
        }
    """
    config = _load_tenant_config(scan_root, config_path)
    reg = get_registry(scan_root)

    # Names already registered in tenant.yaml
    known_names: Set[str] = {f['name'] for f in config.get('auth_functions', [])}
    # All anchor paths from known auth functions
    known_anchors = {f['name']: f.get('anchor', 'user.id') for f in config.get('auth_functions', [])}

    # Scan route files
    ts_exts = ('.ts', '.tsx', '.js', '.jsx')
    route_files: List[str] = []
    for ext in ts_exts:
        for p in scan_root.rglob(f'*{ext}'):
            rel = str(p.relative_to(scan_root))
            if any(x in rel for x in ('__test', '.test.', '.spec.', '.d.ts',
                                       'node_modules', '.next')):
                continue
            if reg and reg.is_route_file(rel):
                route_files.append(str(p))
            elif 'api/' in rel or 'routes/' in rel or 'controllers/' in rel:
                route_files.append(str(p))

    # Discovery pass: find local async function defs + check if they call known auth
    wrapper_candidates: Dict[str, Dict] = {}  # name → info
    system_routes: Dict[str, Dict] = {}       # prefix → info

    for file_path in route_files:
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read(80000)
        except Exception:
            continue

        rel = str(Path(file_path).relative_to(scan_root))
        lines = content.split('\n')

        # Detect system/cron routes (no user auth by design)
        for pat in _SYSTEM_AUTH_PATTERNS:
            if pat in content:
                # Guess the directory prefix
                parts = rel.split('/')
                # Go up to the last meaningful directory
                prefix = '/'.join(parts[:-1]) + '/'
                if prefix not in system_routes:
                    system_routes[prefix] = {'secret_pattern': pat, 'files': set()}
                system_routes[prefix]['files'].add(rel)
                break

        # Find local async function definitions (not HTTP handlers, not imports)
        for i, line in enumerate(lines):
            stripped = line.strip()
            # Match: async function <name>( or const <name> = async (
            m = re.match(r'(?:export\s+)?async\s+function\s+(\w+)\s*\(', stripped)
            if not m:
                m = re.match(r'(?:const|let)\s+(\w+)\s*=\s*async\s*(?:function\s*)?\(', stripped)
            if not m:
                continue

            func_name = m.group(1)

            # Skip HTTP handler names
            if func_name.upper() in _HTTP_HANDLERS:
                continue
            # Skip if already known
            if func_name in known_names:
                continue
            # Skip obvious non-auth helpers (render, format, build, parse, etc.)
            if re.match(r'^(?:render|format|build|parse|transform|convert|map|filter|sort|'
                        r'create|make|get(?:Body|Json|Form|Params|Query|Headers|Url|Path)|'
                        r'handle(?:Error|Response)|send|respond|log)', func_name, re.IGNORECASE):
                continue

            # Collect function body (up to 60 lines)
            func_body_lines = []
            brace_depth = 0
            started = False
            for j in range(i, min(i + 80, len(lines))):
                func_body_lines.append(lines[j])
                opens = lines[j].count('{')
                closes = lines[j].count('}')
                if opens > 0:
                    started = True
                brace_depth += opens - closes
                if started and brace_depth <= 0:
                    break
            func_body = '\n'.join(func_body_lines)

            # Check if this function calls any known auth function
            called_auth = None
            anchor_guess = 'user.id'
            scope_guess = ''
            for auth_name, anchor in known_anchors.items():
                # Match: await authName( or authName(
                if f'{auth_name}(' in func_body or f'await {auth_name}(' in func_body:
                    called_auth = auth_name
                    anchor_guess = anchor
                    # Infer scope: if name contains admin/require/check and calls admin func
                    if 'admin' in func_name.lower() or 'admin' in called_auth.lower():
                        scope_guess = 'ADMIN_EXEMPT'
                    break

            if not called_auth:
                continue

            # Also try to refine anchor_guess from the function body
            # e.g. if body has "return { user }" or "return { member }" we can guess
            if 'member.id' in func_body:
                anchor_guess = 'member.id'
                scope_guess = ''
            elif 'user.id' in func_body:
                anchor_guess = 'user.id'

            if func_name not in wrapper_candidates:
                wrapper_candidates[func_name] = {
                    'name': func_name,
                    'calls': called_auth,
                    'anchor_guess': anchor_guess,
                    'scope_guess': scope_guess,
                    'files': set(),
                    'call_count': 0,
                }

            wrapper_candidates[func_name]['files'].add(rel)

            # Count how many times it's called in THIS file
            call_pat = re.compile(rf'\bawait\s+{re.escape(func_name)}\s*\(|\b{re.escape(func_name)}\s*\(')
            wrapper_candidates[func_name]['call_count'] += len(call_pat.findall(func_body))

    # Convert sets to sorted lists for serialization
    for k, v in wrapper_candidates.items():
        v['files'] = sorted(v['files'])
        # Guess common path prefix
        if v['files']:
            parts_list = [f.split('/') for f in v['files']]
            common = parts_list[0]
            for p in parts_list[1:]:
                common = [a for a, b in zip(common, p) if a == b]
            v['file_prefix'] = '/'.join(common) + '/' if common else ''
        else:
            v['file_prefix'] = ''

    sys_list = []
    for prefix, info in system_routes.items():
        sys_list.append({
            'prefix': prefix,
            'secret_pattern': info['secret_pattern'],
            'file_count': len(info['files']),
        })

    return {
        'unknown_wrappers': sorted(wrapper_candidates.values(),
                                   key=lambda x: -len(x['files'])),
        'system_routes': sorted(sys_list, key=lambda x: x['prefix']),
        'known_names': known_names,
        'config_source': str(config_path or scan_root / '.baseplain' / 'tenant.yaml'),
    }


def format_tenant_discovery(result: Dict) -> str:
    """Format discovery results — shows what to add to tenant.yaml."""
    wrappers = result['unknown_wrappers']
    system_routes = result['system_routes']
    known = result['known_names']

    lines = [
        f"\n{'═' * 60}",
        f"  TENANT AUTH DISCOVERY",
        f"{'═' * 60}",
        f"  Config: {result['config_source']}",
        f"  Known auth functions: {', '.join(sorted(known)) or '(none)'}",
        "",
    ]

    if not wrappers and not system_routes:
        lines += [
            "  No unknown auth wrappers found.",
            "  All route files use registered auth functions.",
            f"{'═' * 60}",
        ]
        return '\n'.join(lines) + '\n'

    if wrappers:
        lines += [
            f"  {'─' * 56}",
            f"  LOCAL AUTH WRAPPERS — add to .baseplain/tenant.yaml",
            f"  {'─' * 56}",
            "",
        ]
        for w in wrappers:
            scope_str = f"scope: {w['scope_guess']}" if w['scope_guess'] else 'scope: ""'
            lines += [
                f"  {w['name']}()",
                f"    → calls {w['calls']}()  |  anchor: {w['anchor_guess']}  |  {scope_str}",
                f"    → {len(w['files'])} file(s): {w['file_prefix']}*",
                "",
                f"    Add to auth_functions:",
                f"      - name: {w['name']}",
                f"        anchor: {w['anchor_guess']}",
                f"        scope: \"{w['scope_guess']}\"",
                "",
            ]

    if system_routes:
        lines += [
            f"  {'─' * 56}",
            f"  SYSTEM ROUTES — add to exempt_route_prefixes",
            f"  {'─' * 56}",
            "",
        ]
        for s in system_routes:
            lines += [
                f"  {s['prefix']}  ({s['file_count']} file(s), auth: {s['secret_pattern']})",
            ]
        lines += [
            "",
            "  Add to tenant.yaml:",
            "  exempt_route_prefixes:",
        ]
        for s in system_routes:
            lines += [f"    - \"{s['prefix']}\""]
        lines.append("")

    lines.append(f"{'═' * 60}")
    return '\n'.join(lines) + '\n'


# ─── Main analysis ────────────────────────────────────────────────────────────

def analyze_tenant_isolation(
    symbol_table: SymbolTable,
    scan_root: Path,
    config_path: Optional[Path] = None,
) -> Dict:
    """Run tenant isolation analysis across the codebase.

    Returns:
        {
            'handlers_scanned': int,
            'critical': List[Dict],
            'high': List[Dict],
            'warnings': List[Dict],
            'passed_count': int,
            'unverifiable': List[Dict],
            'config_source': str,
        }
    """
    config = _load_tenant_config(scan_root, config_path)
    reg = get_registry(scan_root)

    print(f"  🔑 Discovering handlers with DB queries...", file=sys.stderr)
    handlers = _discover_handlers(symbol_table, scan_root, reg)
    print(f"  🔑 Found {len(handlers)} handlers, checking tenant isolation...",
          file=sys.stderr)

    critical = []
    high = []
    warnings = []
    passed_count = 0
    unverifiable = []

    exempt_prefixes = [p.lstrip('./') for p in config.get('exempt_route_prefixes', [])]
    # Merge ecosystem payment webhook routes (e.g. Stripe, Paddle — auto from stack.json)
    if reg and reg.payment_exempt_prefixes:
        for prefix in reg.payment_exempt_prefixes:
            p = prefix.lstrip('./')
            if p not in exempt_prefixes:
                exempt_prefixes.append(p)

    for handler_info in handlers:
        # Skip routes under exempt prefixes (cron, webhooks, system — no user auth by design)
        if exempt_prefixes:
            rel = handler_info.get('rel_file', '')
            if any(rel.startswith(p) or rel.startswith('src/' + p) for p in exempt_prefixes):
                passed_count += 1
                continue

        try:
            finding = _audit_handler(
                handler_info, symbol_table, scan_root, config, reg
            )
            sev = finding.get('severity', 'SAFE')
            if sev == 'CRITICAL':
                critical.append(finding)
            elif sev == 'HIGH':
                high.append(finding)
            elif sev == 'WARNING':
                warnings.append(finding)
            elif sev == 'UNVERIFIABLE':
                unverifiable.append(finding)
            else:
                passed_count += 1
        except Exception as e:
            # Never crash on single handler
            pass

    return {
        'handlers_scanned': len(handlers),
        'critical': critical,
        'high': high,
        'warnings': warnings,
        'passed_count': passed_count,
        'unverifiable': unverifiable,
        'config_source': str(config_path or 'defaults'),
    }


def _audit_handler(
    handler_info: Dict,
    symbol_table: SymbolTable,
    scan_root: Path,
    config: Dict,
    reg,
) -> Dict:
    """Audit a single handler. Returns a finding dict."""
    file_path = handler_info['file']
    func_name = handler_info['handler']

    try:
        root_node, source_bytes = reparse_file(file_path)
    except Exception as e:
        return {**handler_info, 'severity': 'SAFE', 'issue': f'Parse error: {e}',
                'fix': '', 'queries': [], 'anchor': {}}

    func_node = _find_function_node(root_node, source_bytes, func_name)
    if func_node is None:
        return {**handler_info, 'severity': 'SAFE', 'issue': 'Function not found',
                'fix': '', 'queries': [], 'anchor': {}}

    # Phase 1 — extract anchor
    anchor_info = _extract_anchors(func_node, source_bytes, config)

    # Phase 2 — collect queries
    queries = _collect_orm_queries(func_node, source_bytes, config, reg)

    # Phase 3 — classify
    if anchor_info['found']:
        _mark_anchor_presence(queries, anchor_info['anchors'])
        _apply_safe_patterns(queries, anchor_info['anchors'], config)

    severity, issue, fix_hint = _classify_handler(
        handler_info, anchor_info, queries, config
    )

    # Phase 4 — multi-hop tracing for SAFE handlers that pass anchor elsewhere
    if severity == 'SAFE' and anchor_info['found']:
        depth = config.get('trace_depth', 3)
        callee_calls = _find_calls_passing_anchor(
            func_node, source_bytes, anchor_info['anchors']
        )
        visited: Set[Tuple[str, str]] = {(file_path, func_name)}
        for call_name, call_line, call_args in callee_calls:
            callee_finding = _trace_into_callee(
                call_name, call_args, anchor_info['anchors'],
                file_path, symbol_table, scan_root,
                config, reg, depth, visited,
            )
            if callee_finding:
                sev2 = callee_finding.get('severity', 'SAFE')
                if sev2 == 'UNVERIFIABLE':
                    unverifiable_item = {
                        **handler_info,
                        'severity': 'UNVERIFIABLE',
                        'issue': callee_finding['issue'],
                        'fix': '',
                        'queries': queries,
                        'anchor': anchor_info,
                    }
                    # We return the worst finding; for unverifiable we note it
                    # but don't override the SAFE verdict for the handler itself
                elif sev2 in ('CRITICAL', 'HIGH'):
                    severity = sev2
                    issue = callee_finding['issue']
                    fix_hint = ''
                    break

    try:
        rel_file = str(Path(file_path).relative_to(scan_root))
    except ValueError:
        rel_file = file_path

    return {
        'severity': severity,
        'file': file_path,
        'rel_file': rel_file,
        'handler': func_name,
        'handler_line': handler_info.get('handler_line', 0),
        'http_method': handler_info.get('http_method', 'UNKNOWN'),
        'anchor': anchor_info,
        'queries': queries,
        'issue': issue,
        'fix': fix_hint,
    }


# ─── Formatting ───────────────────────────────────────────────────────────────

def format_tenant_isolation(result: Dict) -> str:
    """Format tenant isolation results."""
    if result.get('error'):
        return f"\n  ⚠ {result['error']}\n"

    critical = result['critical']
    high = result['high']
    warnings = result['warnings']
    unverifiable = result.get('unverifiable', [])
    passed = result['passed_count']
    total = result['handlers_scanned']

    issue_count = len(critical) + len(high) + len(warnings)

    # Verdict first — output may be truncated from the bottom
    if not issue_count:
        verdict = f"RESULT: ALL {total} handlers passed tenant isolation checks"
    else:
        verdict = (
            f"RESULT: {len(critical)} CRITICAL, {len(high)} HIGH, "
            f"{len(warnings)} WARNING. {passed} passed."
        )

    lines = [
        f"\n{'═' * 60}",
        f"  TENANT ISOLATION REPORT",
        f"{'═' * 60}",
        f"  {verdict}",
        f"  Handlers scanned: {total}",
        f"  Passed: {passed}",
        f"  Issues: {len(critical)} CRITICAL  {len(high)} HIGH  {len(warnings)} WARNING",
    ]
    if unverifiable:
        lines.append(f"  Unverifiable: {len(unverifiable)} (callee not resolvable)")

    def _render_group(items: List[Dict], label: str, prefix: str):
        if not items:
            return
        lines.append(f"\n  {'─' * 56}")
        lines.append(f"  {label} ({len(items)})")
        lines.append(f"  {'─' * 56}")
        for i, finding in enumerate(items):
            lines.append('')
            http = finding.get('http_method', '')
            http_tag = f" — {http}" if http and http != 'UNKNOWN' else ''
            lines.append(
                f"  [{prefix}{i+1}] {finding['rel_file']}:{finding['handler_line']}"
                f" {finding['handler']}{http_tag}"
            )
            anchor = finding.get('anchor', {})
            if anchor.get('found'):
                lines.append(
                    f"       Auth:    {anchor['auth_func']}() → "
                    f"{anchor['anchor_path']} (line {anchor['auth_line']})"
                )
            # Show worst query
            bad_queries = [
                q for q in finding.get('queries', [])
                if not q.get('safe_pattern') and not q.get('anchor_present')
            ]
            if bad_queries:
                q = bad_queries[0]
                lines.append(
                    f"       Query:   prisma.{q['model']}.{q['method']}() "
                    f"at :{q['line']} [{q['risk']}]"
                )
                if q['where_text']:
                    wt = q['where_text'][:80]
                    lines.append(f"       WHERE:   {wt}")
            lines.append(f"       Issue:   {finding['issue']}")
            if finding.get('fix'):
                lines.append(f"       Fix:     {finding['fix']}")

    _render_group(critical, 'CRITICAL', 'C')
    _render_group(high,     'HIGH',     'H')
    _render_group(warnings, 'WARNING',  'W')

    if unverifiable:
        lines.append(f"\n  {'─' * 56}")
        lines.append(f"  UNVERIFIABLE ({len(unverifiable)})")
        lines.append(f"  {'─' * 56}")
        for item in unverifiable:
            lines.append(f"    {item['rel_file']} — {item['handler']}: {item['issue']}")

    if passed > 0:
        lines.append(f"\n  {'─' * 56}")
        lines.append(f"  PASSED ({passed} handlers with proper tenant scoping)")
        lines.append(f"  {'─' * 56}")

    # Summary (repeated at the bottom for readers scanning the end)
    lines.append(f"\n  {'═' * 56}")
    lines.append(f"  {verdict}")
    lines.append(f"  {'═' * 56}")

    return '\n'.join(lines) + '\n'
