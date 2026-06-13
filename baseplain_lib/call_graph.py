"""
Call graph builder for TypeScript/TSX codebases.

Builds a depth-limited call tree from a specific function, resolving
cross-file function references via the symbol table. Aggressively filters
noise: only shows calls resolvable to internal codebase files.
"""

from pathlib import Path
from typing import List, Dict, Optional, Set
import re as _re
import sys

from .symbol_table import SymbolTable, reparse_file, _get_text


# ─── Noise filters ──────────────────────────────────────────────────────────
# These are never interesting in a call graph. We exclude them entirely.

# JS/TS built-in objects and globals
_BUILTIN_OBJECTS = frozenset({
    'Math', 'Date', 'JSON', 'Object', 'Array', 'String', 'Number',
    'Boolean', 'RegExp', 'Map', 'Set', 'WeakMap', 'WeakSet', 'Symbol',
    'Promise', 'Proxy', 'Reflect', 'Error', 'TypeError', 'RangeError',
    'console', 'window', 'document', 'globalThis', 'navigator',
    'localStorage', 'sessionStorage', 'performance', 'crypto',
    'URLSearchParams', 'URL', 'Headers', 'FormData', 'Blob', 'File',
    'AbortController', 'TextEncoder', 'TextDecoder', 'Intl',
    'setTimeout', 'setInterval', 'clearTimeout', 'clearInterval',
    'requestAnimationFrame', 'cancelAnimationFrame', 'queueMicrotask',
    'atob', 'btoa', 'fetch', 'structuredClone',
})

# Common chained method names that are always noise (called on arrays, strings, etc.)
_BUILTIN_METHODS = frozenset({
    'map', 'filter', 'reduce', 'forEach', 'find', 'findIndex', 'some',
    'every', 'flat', 'flatMap', 'sort', 'reverse', 'slice', 'splice',
    'concat', 'join', 'includes', 'indexOf', 'lastIndexOf', 'at',
    'push', 'pop', 'shift', 'unshift', 'fill', 'keys', 'values',
    'entries', 'from', 'of', 'isArray',
    'split', 'trim', 'trimStart', 'trimEnd', 'replace', 'replaceAll',
    'match', 'matchAll', 'search', 'startsWith', 'endsWith', 'repeat',
    'padStart', 'padEnd', 'charAt', 'charCodeAt', 'codePointAt',
    'normalize', 'substring', 'toLowerCase', 'toUpperCase', 'toString',
    'toFixed', 'toPrecision', 'toLocaleString',
    'assign', 'freeze', 'defineProperty', 'getOwnPropertyNames',
    'hasOwnProperty', 'create', 'is',
    'then', 'catch', 'finally', 'resolve', 'reject', 'all', 'allSettled',
    'race', 'any',
    'has', 'get', 'set', 'delete', 'clear', 'add', 'size',
    'log', 'warn', 'error', 'info', 'debug', 'trace', 'table',
    'dir', 'time', 'timeEnd', 'group', 'groupEnd', 'assert', 'count',
    'stringify', 'parse',
    'now', 'getTime', 'getFullYear', 'getMonth', 'getDate',
    'toISOString', 'toJSON',
    'floor', 'ceil', 'round', 'abs', 'max', 'min', 'random',
    'pow', 'sqrt', 'sign', 'trunc',
    'createElement', 'querySelector', 'querySelectorAll',
    'getElementById', 'addEventListener', 'removeEventListener',
    'preventDefault', 'stopPropagation',
    'append', 'remove', 'setAttribute', 'getAttribute',
    'test', 'exec',
    'next', 'return', 'throw',
    'bind', 'call', 'apply',
    'encode', 'decode',
    'abort', 'signal',
})

# Standalone function names that are always noise
_BUILTIN_FUNCTIONS = frozenset({
    'parseInt', 'parseFloat', 'isNaN', 'isFinite', 'encodeURIComponent',
    'decodeURIComponent', 'encodeURI', 'decodeURI',
    'require', 'import',
    'Boolean', 'Number', 'String', 'BigInt',
})

# React internals — hooks are noise in a call graph (they're framework plumbing)
_REACT_NOISE = frozenset({
    'useState', 'useEffect', 'useCallback', 'useMemo', 'useRef',
    'useContext', 'useReducer', 'useLayoutEffect', 'useImperativeHandle',
    'useDebugValue', 'useDeferredValue', 'useTransition', 'useId',
    'useSyncExternalStore', 'useInsertionEffect', 'useOptimistic',
    'useFormStatus', 'useFormState', 'useActionState',
    'createElement', 'cloneElement', 'createContext', 'forwardRef',
    'memo', 'lazy', 'Suspense', 'Fragment', 'StrictMode',
    'startTransition', 'flushSync',
})

# Next.js framework functions
_NEXTJS_NOISE = frozenset({
    'notFound', 'redirect', 'permanentRedirect', 'revalidatePath',
    'revalidateTag', 'cookies', 'headers', 'NextResponse',
    'useRouter', 'usePathname', 'useSearchParams', 'useParams',
    'useSelectedLayoutSegment', 'useSelectedLayoutSegments',
    'generateMetadata', 'generateStaticParams',
})

# Common library utility calls that are never interesting
_LIBRARY_NOISE = frozenset({
    'captureException', 'captureMessage', 'withScope',  # Sentry
    'toast', 'toast.success', 'toast.error', 'toast.warning',  # toast
    'cn', 'clsx', 'twMerge', 'cva',  # classname utilities
    'z',  # Zod — schema building is noise in a call graph
})

# Max children per node before we collapse
MAX_CHILDREN_PER_NODE = 25

# Max total nodes in the whole tree
MAX_TOTAL_NODES = 200


def _is_noise(call_name: str) -> bool:
    """Check if a call is noise that should be excluded from the graph."""
    # Direct match on standalone functions
    if call_name in _BUILTIN_FUNCTIONS or call_name in _REACT_NOISE or \
       call_name in _NEXTJS_NOISE or call_name in _LIBRARY_NOISE:
        return True

    # Member expression: check object and method parts
    if '.' in call_name:
        parts = call_name.split('.')

        # First part is a builtin object: Math.random, console.log, JSON.stringify
        if parts[0] in _BUILTIN_OBJECTS:
            return True

        # Last part is a builtin method: arr.map, str.split, promise.then
        if parts[-1] in _BUILTIN_METHODS:
            return True

        # React/Next noise as member: React.createElement, NextResponse.json
        if parts[0] in _REACT_NOISE or parts[0] in _NEXTJS_NOISE:
            return True

        # Library noise: toast.error, z.object
        if call_name in _LIBRARY_NOISE or parts[0] in _LIBRARY_NOISE:
            return True

    return False


# ─── Core graph builder ─────────────────────────────────────────────────────

def build_call_graph(
    function_name: str,
    source_file: str,
    symbol_table: SymbolTable,
    scan_root: Path,
    depth: int = 3,
) -> Dict:
    """Build a call tree from a function.

    Only includes calls resolvable to internal codebase files (via symbol table)
    or significant local function calls. Filters out all JS/TS builtins,
    React hooks, and common library noise.
    """
    visited = set()
    total_nodes = [0]

    root = _build_node(
        function_name, source_file, symbol_table, scan_root,
        depth, visited, total_nodes,
    )

    if root is None:
        return {
            'name': function_name,
            'file': str(Path(source_file).relative_to(scan_root)),
            'line': 0,
            'calls': [],
            'is_external': False,
            'is_cycle': False,
            'error': f"Function '{function_name}' not found in {Path(source_file).name}",
        }

    return root


def _build_node(
    func_name: str,
    file_path: str,
    symbol_table: SymbolTable,
    scan_root: Path,
    remaining_depth: int,
    visited: Set,
    total_nodes: list,
) -> Optional[Dict]:
    """Recursively build a call tree node."""

    if file_path is None:
        return None

    rel_path = str(Path(file_path).relative_to(scan_root))
    key = (file_path, func_name)

    # Global node cap
    if total_nodes[0] >= MAX_TOTAL_NODES:
        return None

    total_nodes[0] += 1

    # Cycle detection
    if key in visited:
        return {
            'name': func_name,
            'file': rel_path,
            'line': 0,
            'calls': [],
            'is_external': False,
            'is_cycle': True,
        }

    visited.add(key)

    # Find the function's line number from exports
    line = 0
    export = symbol_table.find_export(func_name, file_path)
    if export:
        line = export.line

    # If we've hit depth limit, return a leaf node
    if remaining_depth <= 0:
        visited.discard(key)
        return {
            'name': func_name,
            'file': rel_path,
            'line': line,
            'calls': [],
            'is_external': False,
            'is_cycle': False,
        }

    # Parse the file and find calls within this function's body.
    # If this file is a barrel (re-export only), follow the chain to the actual file.
    actual_file = file_path
    try:
        root_node, source_bytes = reparse_file(actual_file)
        func_node = _find_function_node(root_node, source_bytes, func_name)

        if func_node is None:
            # Function body not in this file — check for re-export chain
            reexport_file = _follow_reexport_chain(file_path, func_name, symbol_table, scan_root)
            if reexport_file and reexport_file != file_path:
                actual_file = reexport_file
                root_node, source_bytes = reparse_file(actual_file)
                # Update line from the actual definition
                for exp in symbol_table.exports.get(actual_file, []):
                    if exp.name == func_name:
                        line = exp.line
                        break

        called_functions = _extract_calls_in_function(
            root_node, source_bytes, func_name
        )
    except Exception as e:
        print(f"  ⚠ Call graph scan failed for {Path(file_path).name}: {e}",
              file=sys.stderr)
        visited.discard(key)
        return {
            'name': func_name,
            'file': rel_path,
            'line': line,
            'calls': [],
            'is_external': False,
            'is_cycle': False,
        }

    # Resolve each called function and recurse.
    # Strategy: resolve FIRST. If it resolves to an internal file, always keep it.
    # Only apply noise filter to calls that don't resolve (external/builtin).
    #
    # JSX calls are separated upfront and processed in a second pass AFTER the
    # regular call pass completes. This is critical: called_functions is ordered
    # by AST traversal (hooks/handlers first, JSX return last), so if MAX_TOTAL_NODES
    # is hit during the regular pass the loop would break before ever reaching the
    # JSX entries. The JSX pass runs unconditionally with its own MAX_JSX_CHILDREN
    # cap and does not contribute to the shared total_nodes budget.
    regular_calls = [(n, l, m, p) for n, l, m, is_j, p in called_functions if not is_j]
    jsx_calls     = [(n, l, p)    for n, l, m, is_j, p in called_functions if     is_j]

    def _resolve_one(call_name, is_member):
        resolved = _resolve_call(call_name, actual_file, symbol_table)
        if not resolved and '.' in call_name:
            short_name = call_name.split('.')[-1]
            if short_name != func_name:
                resolved = _resolve_call(short_name, actual_file, symbol_table)
        if not resolved and not is_member and not _is_noise(call_name):
            local_func = _find_function_node(root_node, source_bytes, call_name)
            if local_func and call_name != func_name:
                resolved = (actual_file, call_name)
        return resolved

    # Pass 1 — regular function calls (subject to total_nodes budget)
    child_nodes = []
    for call_name, call_line, is_member, jsx_props in regular_calls:
        if total_nodes[0] >= MAX_TOTAL_NODES:
            break
        resolved = _resolve_one(call_name, is_member)
        if resolved:
            child = _build_node(
                resolved[1], resolved[0], symbol_table,
                scan_root, remaining_depth - 1, visited, total_nodes,
            )
            if child:
                child_nodes.append(child)

    # Pass 2 — JSX component edges (own budget, never gated by total_nodes)
    MAX_JSX_CHILDREN = 20
    jsx_child_nodes = []
    for call_name, call_line, jsx_props in jsx_calls:
        if len(jsx_child_nodes) >= MAX_JSX_CHILDREN:
            break
        resolved = _resolve_one(call_name, False)
        if resolved:
            child = _build_node(
                resolved[1], resolved[0], symbol_table,
                scan_root, remaining_depth - 1, visited, total_nodes,
            )
            if child:
                child['is_jsx'] = True
                if jsx_props:
                    child['jsx_props'] = jsx_props
                jsx_child_nodes.append(child)

    # Cap regular calls; JSX already capped above
    truncated = 0
    if len(child_nodes) > MAX_CHILDREN_PER_NODE:
        truncated = len(child_nodes) - MAX_CHILDREN_PER_NODE
        child_nodes = child_nodes[:MAX_CHILDREN_PER_NODE]

    jsx_truncated = len(jsx_calls) - len(jsx_child_nodes) if len(jsx_calls) > len(jsx_child_nodes) else 0
    child_nodes = child_nodes + jsx_child_nodes

    visited.discard(key)

    node = {
        'name': func_name,
        'file': rel_path,
        'line': line,
        'calls': child_nodes,
        'is_external': False,
        'is_cycle': False,
    }
    if truncated:
        node['truncated'] = truncated
    if jsx_truncated:
        node['jsx_truncated'] = jsx_truncated

    return node


def _follow_reexport_chain(file_path: str, func_name: str,
                            symbol_table: SymbolTable, scan_root: Path,
                            max_hops: int = 5) -> Optional[str]:
    """Follow re-export chain to find the file where a function is actually defined.

    For: index.ts re-exports dispatchCommand from ./registry
    Returns the path to registry.ts where the function body lives.
    """
    from .graph_resolver import resolve_import

    current_file = file_path
    for _ in range(max_hops):
        for exp in symbol_table.exports.get(current_file, []):
            if exp.name == func_name and exp.kind == 're-export' and exp.re_export_source:
                resolved = resolve_import(exp.re_export_source, current_file,
                                           str(scan_root))
                if resolved:
                    next_file = str(resolved)
                    # Check if the function is actually defined here
                    try:
                        root, src = reparse_file(next_file)
                        if _find_function_node(root, src, func_name):
                            return next_file
                    except Exception:
                        pass
                    # Keep following the chain
                    current_file = next_file
                    break
        else:
            break  # No re-export found, stop

    return None


def _resolve_call(call_name: str, in_file: str, symbol_table: SymbolTable):
    """Resolve a function call to its source file and export name.

    Handles:
    - Direct: foo → imported foo from file X
    - Member: obj.method → imported obj from file X, method is a property

    Returns (resolved_file, export_name) or None if external/unresolvable.
    """
    # Direct match: check imports in this file
    for imp in symbol_table.imports.get(in_file, []):
        if imp.local_name == call_name and imp.resolved_file:
            return (imp.resolved_file, imp.original_name)

    # Check if it's defined in the same file
    for exp in symbol_table.exports.get(in_file, []):
        if exp.name == call_name:
            return (in_file, call_name)

    # Class static method: ClassName.method() in the same file (Bug #15 fix)
    if '.' in call_name:
        parts = call_name.split('.')
        class_name = parts[0]
        method_name = parts[-1]
        # Check if the class is defined/exported in the current file
        for exp in symbol_table.exports.get(in_file, []):
            if exp.name == class_name and exp.kind == 'class':
                return (in_file, method_name)

    # Member expression: obj.method → resolve obj, then follow into its file
    # to find what 'method' maps to
    if '.' in call_name:
        parts = call_name.split('.')
        obj_name = parts[0]
        prop_name = parts[-1]

        # Find the import for the object
        for imp in symbol_table.imports.get(in_file, []):
            if imp.local_name == obj_name and imp.resolved_file:
                # Look in the resolved file for what prop_name maps to.
                # Pattern: export const obj = { prop: localFunc }
                # The localFunc is what we want to resolve to.
                target = _resolve_object_property(
                    imp.resolved_file, imp.original_name, prop_name, symbol_table,
                )
                if target:
                    return target
                # Fallback: the property name itself might be an export
                for exp in symbol_table.exports.get(imp.resolved_file, []):
                    if exp.name == prop_name:
                        return (imp.resolved_file, prop_name)
                # Namespace re-export: the resolved file does
                # `export * as obj from './x'` (registered as a '*' import) —
                # follow to ./x and resolve prop against its exports
                for ns_imp in symbol_table.imports.get(imp.resolved_file, []):
                    if (ns_imp.local_name == imp.original_name
                            and ns_imp.original_name == '*'
                            and ns_imp.resolved_file):
                        for exp in symbol_table.exports.get(ns_imp.resolved_file, []):
                            if exp.name == prop_name:
                                return (ns_imp.resolved_file, prop_name)

    return None


def _resolve_object_property(file_path: str, obj_name: str, prop_name: str,
                               symbol_table: SymbolTable):
    """Resolve obj.prop to the actual function it references.

    For: export const handlers = { setup_google_reviews: setupGoogleReviews }
    Calling _resolve_object_property(file, 'handlers', 'setup_google_reviews')
    returns (file, 'setupGoogleReviews') — the local function.

    Then we can check if that function is exported or defined locally.
    """
    try:
        root_node, source_bytes = reparse_file(file_path)
    except Exception:
        return None

    # Find the object definition
    values = _resolve_registry_values(root_node, source_bytes, obj_name)
    # values contains things like 'setupGoogleReviews' or 'otherModule.func'

    # Also build a key→value map from the object
    value_map = _resolve_registry_key_value_map(root_node, source_bytes, obj_name)

    # Check if prop_name has a mapping
    mapped_value = value_map.get(prop_name)
    if mapped_value:
        # It's a local function name → check if it's defined/exported in this file
        if '.' not in mapped_value:
            # Local function reference
            for exp in symbol_table.exports.get(file_path, []):
                if exp.name == mapped_value:
                    return (file_path, mapped_value)
            # Even if not exported, it exists as a local function
            return (file_path, mapped_value)
        else:
            # It's a member expression (anotherImport.func) — recurse
            return _resolve_call(mapped_value, file_path, symbol_table)

    return None


def _resolve_registry_key_value_map(root_node, source: bytes, obj_name: str) -> Dict:
    """Build a key→value name map from a const object.

    For: const handlers = { add_fields: fieldMutationHandlers.add_fields, ... }
    Returns: {'add_fields': 'fieldMutationHandlers.add_fields', ...}
    """
    result = {}

    def visit(node):
        if node.type == 'variable_declarator':
            name_node = None
            obj_node = None
            for child in node.children:
                if child.type == 'identifier' and _get_text(child, source) == obj_name:
                    name_node = child
                if child.type == 'object':
                    obj_node = child

            if name_node and obj_node:
                for child in obj_node.children:
                    if child.type == 'pair':
                        key_name = None
                        val_name = None
                        found_colon = False
                        for pc in child.children:
                            if pc.type == 'property_identifier' and not found_colon:
                                key_name = _get_text(pc, source)
                            if pc.type == ':':
                                found_colon = True
                            elif found_colon:
                                if pc.type == 'identifier':
                                    val_name = _get_text(pc, source)
                                elif pc.type == 'member_expression':
                                    parts = []
                                    _collect_member_parts(pc, source, parts)
                                    val_name = '.'.join(parts)
                                break
                        if key_name and val_name:
                            result[key_name] = val_name

        for child in node.children:
            visit(child)

    visit(root_node)
    return result


def _extract_jsx_props(jsx_node, source: bytes) -> Optional[str]:
    """Extract a compact prop summary from a JSX element node.

    For: <ChatHeader credits={credits} hasMessages={messages.length > 0} onClear={handleClear} />
    Returns: "credits={credits}  hasMessages={messages.length>0}  onClear={handleClear}"

    Boolean props (<Foo disabled />) are shown as bare names.
    Long expressions are truncated at 22 chars.
    """
    parts = []
    for child in jsx_node.children:
        if child.type != 'jsx_attribute':
            continue
        prop_name = None
        prop_val = None
        for ac in child.children:
            if ac.type == 'property_identifier' and prop_name is None:
                prop_name = _get_text(ac, source)
            elif ac.type == 'jsx_expression':
                # Strip surrounding { }
                inner = _get_text(ac, source).strip()
                if inner.startswith('{') and inner.endswith('}'):
                    inner = inner[1:-1].strip()
                # Remove newlines / excess whitespace
                inner = ' '.join(inner.split())
                if len(inner) > 22:
                    inner = inner[:19] + '...'
                prop_val = inner
            elif ac.type in ('string', 'template_string'):
                raw = _get_text(ac, source)
                if len(raw) > 22:
                    raw = raw[:19] + '...'
                prop_val = raw
        if prop_name:
            if prop_val is not None:
                parts.append(f'{prop_name}={{{prop_val}}}')
            else:
                parts.append(prop_name)  # boolean prop like disabled, required
    return '  '.join(parts) if parts else None


def _extract_calls_in_function(root_node, source: bytes,
                                target_func: str) -> List[tuple]:
    """Extract all function calls within a specific function's body.

    Handles:
    - Direct calls: foo(args)
    - Member calls: obj.foo(args)
    - this.method(args) inside a class → also emits the bare method name
    - Promise chains: .then(cb)/.catch(cb)/.finally(cb) → emits identifier callbacks
    - Registry dispatch: handlers[key](args) → resolves all handler values
    - Ref indirection: someRef.current(args) → resolves the assigned function
    - JSX components: <Foo /> and <Foo>...</Foo> → implicit call to Foo

    Returns list of (call_name, line, is_member_call, is_jsx_call, jsx_props).
    """
    calls = []
    func_node = _find_function_node(root_node, source, target_func)

    if func_node is None:
        func_node = root_node

    seen = set()

    def visit(node):
        # new ClassName() — treat as a call to the class constructor
        if node.type == 'new_expression' and node.children:
            # Children: ['new' keyword, identifier/member_expression, arguments]
            for nc in node.children:
                if nc.type == 'identifier':
                    class_name = _get_text(nc, source)
                    line = node.start_point[0] + 1
                    key = (class_name, line)
                    if key not in seen:
                        seen.add(key)
                        calls.append((class_name, line, False, False, None))
                    break

        # JSX component calls: <Foo /> and <Foo>...</Foo>
        # Handle jsx_self_closing_element (<Foo />) and jsx_opening_element
        # (the opening tag of <Foo>...</Foo>). Skip lowercase = HTML natives.
        if node.type in ('jsx_self_closing_element', 'jsx_opening_element'):
            for child in node.children:
                if child.type == 'identifier':
                    comp_name = _get_text(child, source)
                    # Uppercase first char = React component; lowercase = HTML element
                    if comp_name and comp_name[0].isupper():
                        line = node.start_point[0] + 1
                        key = (comp_name, line)
                        if key not in seen:
                            seen.add(key)
                            props = _extract_jsx_props(node, source)
                            calls.append((comp_name, line, False, True, props))
                    break
                elif child.type == 'member_expression':
                    # <Namespace.Component /> pattern
                    parts = []
                    _collect_member_parts(child, source, parts)
                    comp_name = '.'.join(parts)
                    if comp_name and parts[0][0].isupper():
                        line = node.start_point[0] + 1
                        key = (comp_name, line)
                        if key not in seen:
                            seen.add(key)
                            props = _extract_jsx_props(node, source)
                            calls.append((comp_name, line, True, True, props))
                    break

        if node.type == 'call_expression' and node.children:
            callee = node.children[0]
            call_name = None
            is_member = False

            if callee.type == 'identifier':
                call_name = _get_text(callee, source)

            elif callee.type == 'member_expression':
                is_member = True
                parts = []
                _collect_member_parts(callee, source, parts)
                call_name = '.'.join(parts)

                # Ref indirection: someRef.current(args)
                if len(parts) == 2 and parts[1] == 'current':
                    ref_name = parts[0]
                    resolved = _resolve_ref_current(root_node, source, ref_name)
                    if resolved:
                        line = node.start_point[0] + 1
                        key = (resolved, line)
                        if key not in seen:
                            seen.add(key)
                            calls.append((resolved, line, False, False, None))

                # this.method() inside a class — emit the bare method name so
                # it resolves to the enclosing class's method definition
                if len(parts) == 2 and parts[0] == 'this':
                    method_name = parts[1]
                    if _enclosing_class_has_method(node, source, method_name):
                        line = node.start_point[0] + 1
                        key = (method_name, line)
                        if key not in seen:
                            seen.add(key)
                            calls.append((method_name, line, False, False, None))

                # Promise chain: fetchX().then(cb) / .catch(cb) / .finally(cb)
                # Inline arrow/function callbacks are walked by the normal
                # recursion below; identifier callbacks (references to a
                # local/imported function) are emitted here as call edges.
                if parts and parts[-1] in ('then', 'catch', 'finally'):
                    for arg_container in node.children:
                        if arg_container.type != 'arguments':
                            continue
                        for arg in arg_container.children:
                            if arg.type == 'identifier':
                                cb_name = _get_text(arg, source)
                                line = node.start_point[0] + 1
                                key = (cb_name, line)
                                if key not in seen:
                                    seen.add(key)
                                    calls.append((cb_name, line, False, False, None))

            elif callee.type == 'subscript_expression':
                # Registry dispatch: handlers[key](args)
                obj_name = None
                for child in callee.children:
                    if child.type == 'identifier':
                        obj_name = _get_text(child, source)
                        break
                if obj_name:
                    registry_values = _resolve_registry_values(root_node, source, obj_name)
                    line = node.start_point[0] + 1
                    for val_name in registry_values:
                        key = (val_name, line)
                        if key not in seen:
                            seen.add(key)
                            calls.append((val_name, line, '.' in val_name, False, None))

            if call_name:
                line = node.start_point[0] + 1
                key = (call_name, line)
                if key not in seen:
                    seen.add(key)
                    calls.append((call_name, line, is_member, False, None))

        for child in node.children:
            visit(child)

    visit(func_node)
    return calls


def _resolve_registry_values(root_node, source: bytes, obj_name: str) -> List[str]:
    """Resolve all values from a registry/record object definition.

    For: const handlers = { key1: foo, key2: bar.baz }
    Returns: ['foo', 'bar.baz']
    """
    values = []

    def visit(node):
        if node.type == 'variable_declarator':
            name_node = None
            obj_node = None
            for child in node.children:
                if child.type == 'identifier' and _get_text(child, source) == obj_name:
                    name_node = child
                if child.type == 'object':
                    obj_node = child

            if name_node and obj_node:
                for child in obj_node.children:
                    if child.type == 'pair':
                        # Extract the value (right side of key: value)
                        found_colon = False
                        for pc in child.children:
                            if pc.type == ':':
                                found_colon = True
                            elif found_colon:
                                if pc.type == 'identifier':
                                    values.append(_get_text(pc, source))
                                elif pc.type == 'member_expression':
                                    parts = []
                                    _collect_member_parts(pc, source, parts)
                                    values.append('.'.join(parts))
                                break

        for child in node.children:
            visit(child)

    visit(root_node)
    return values


def _enclosing_class_has_method(node, source: bytes, method_name: str) -> bool:
    """Check if the nearest enclosing class defines a method with this name.

    Used to resolve this.method() calls to the enclosing class's method.
    """
    current = node.parent
    while current is not None:
        if current.type == 'class_body':
            for member in current.children:
                if member.type == 'method_definition':
                    for mc in member.children:
                        if mc.type in ('property_identifier', 'identifier'):
                            if _get_text(mc, source) == method_name:
                                return True
                            break
            return False
        current = current.parent
    return False


def _resolve_ref_current(root_node, source: bytes, ref_name: str) -> Optional[str]:
    """Resolve someRef.current = X assignments to find what function X is.

    Scans for: someRef.current = functionName
    Returns the function name, or None.
    """
    result = [None]

    def visit(node):
        if result[0]:
            return
        if node.type == 'assignment_expression':
            lhs = None
            rhs = None
            found_eq = False
            for child in node.children:
                if child.type == 'member_expression' and not found_eq:
                    lhs = child
                if child.type == '=':
                    found_eq = True
                elif found_eq and child.type in ('identifier', 'arrow_function', 'member_expression'):
                    rhs = child
                    break

            if lhs and rhs:
                parts = []
                _collect_member_parts(lhs, source, parts)
                if len(parts) == 2 and parts[0] == ref_name and parts[1] == 'current':
                    if rhs.type == 'identifier':
                        result[0] = _get_text(rhs, source)
                    elif rhs.type == 'member_expression':
                        rhs_parts = []
                        _collect_member_parts(rhs, source, rhs_parts)
                        result[0] = '.'.join(rhs_parts)

        for child in node.children:
            visit(child)

    visit(root_node)
    return result[0]


def _find_function_node(root_node, source: bytes, func_name: str):
    """Find the AST node for a specific function by name."""
    result = [None]

    def visit(node):
        if result[0]:
            return

        if node.type == 'function_declaration':
            for child in node.children:
                if child.type == 'identifier' and _get_text(child, source) == func_name:
                    result[0] = node
                    return

        # Arrow function assigned to a variable:
        #   const foo = () => {}
        #   const foo = useCallback(() => {}, [deps])
        #   const foo = useMemo(() => {}, [deps])
        if node.type == 'variable_declarator':
            name_match = False
            for child in node.children:
                if child.type == 'identifier' and _get_text(child, source) == func_name:
                    name_match = True
                    break
            if name_match:
                # Search for arrow_function anywhere in the subtree
                arrow = _find_nested_arrow(node)
                if arrow:
                    result[0] = arrow
                    return

        # Method definition in a class
        if node.type == 'method_definition':
            for child in node.children:
                if child.type in ('property_identifier', 'identifier'):
                    if _get_text(child, source) == func_name:
                        result[0] = node
                        return

        # CommonJS: exports.fn = async (params) => {} or module.exports.fn = function() {}
        if node.type == 'assignment_expression':
            lhs = None
            rhs = None
            found_eq = False
            for child in node.children:
                if child.type == '=':
                    found_eq = True
                elif not found_eq:
                    lhs = child
                elif found_eq and rhs is None:
                    rhs = child
            if lhs is not None and rhs is not None and lhs.type == 'member_expression':
                lhs_text = _get_text(lhs, source)
                # Match exports.fn or module.exports.fn
                if lhs_text in (f'exports.{func_name}',
                                 f'module.exports.{func_name}'):
                    if rhs.type in ('arrow_function', 'function_expression',
                                    'function_declaration'):
                        result[0] = rhs
                        return
                    # async arrow may be wrapped — dig for it
                    arrow = _find_nested_arrow(rhs)
                    if arrow:
                        result[0] = arrow
                        return

        # Class declaration: new ClassName() → find the constructor
        if node.type == 'class_declaration':
            class_name_node = None
            class_body = None
            for child in node.children:
                if child.type in ('type_identifier', 'identifier'):
                    class_name_node = child
                elif child.type == 'class_body':
                    class_body = child

            if class_name_node and _get_text(class_name_node, source) == func_name:
                # Return the constructor if it exists, otherwise the class body
                if class_body:
                    for member in class_body.children:
                        if member.type == 'method_definition':
                            for mc in member.children:
                                if mc.type in ('property_identifier', 'identifier'):
                                    if _get_text(mc, source) == 'constructor':
                                        result[0] = member
                                        return
                    # No constructor — return the whole class body
                    result[0] = class_body
                    return

        for child in node.children:
            visit(child)

    visit(root_node)
    return result[0]


def _find_nested_arrow(node):
    """Find the first arrow_function in a node's subtree.

    Handles: const x = () => {}, const x = useCallback(() => {}, []),
    const x = useMemo(() => {}, [])
    """
    for child in node.children:
        if child.type == 'arrow_function':
            return child
        if child.type in ('call_expression', 'arguments', 'parenthesized_expression'):
            found = _find_nested_arrow(child)
            if found:
                return found
    return None


def _collect_member_parts(node, source: bytes, parts: list):
    """Collect parts of a member expression: a.b.c -> ['a', 'b', 'c']."""
    if node.type == 'member_expression':
        for child in node.children:
            if child.type == 'member_expression':
                _collect_member_parts(child, source, parts)
            elif child.type in ('identifier', 'property_identifier'):
                parts.append(_get_text(child, source))
            elif child.type == 'this':
                parts.append('this')
    elif node.type in ('identifier', 'property_identifier'):
        parts.append(_get_text(node, source))
    elif node.type == 'this':
        parts.append('this')


# ─── Inbound JSX tree ────────────────────────────────────────────────────────
# Walk UPWARD through JSX render edges: "who renders <Foo />?"
# Uses symbol_table.import_consumers (already built) + live AST scans to
# find enclosing component names. Handles barrel re-exports transparently.

_MAX_INBOUND_PARENTS = 20   # max render sites per node (breadth)


def build_inbound_jsx_tree(
    component_name: str,
    source_file: str,
    symbol_table: SymbolTable,
    scan_root: Path,
    depth: int = 5,
) -> Dict:
    """Build an inbound JSX tree: who renders <component_name />, and who renders those?

    Direction is the opposite of --call-graph (outbound).
    Useful for: finding every page that ultimately renders a component,
    debugging prop mismatches across render sites, detecting unreachable components.
    """
    visited: Set = set()
    node = _build_inbound_node(
        component_name, source_file, symbol_table, scan_root, depth, visited
    )
    if node is None:
        return {
            'name': component_name,
            'file': str(Path(source_file).relative_to(scan_root)),
            'line': 0,
            'parents': [],
            'error': f"Component '{component_name}' not found in {Path(source_file).name}",
        }
    return node


def _build_inbound_node(
    component_name: str,
    component_file: str,
    symbol_table: SymbolTable,
    scan_root: Path,
    remaining_depth: int,
    visited: Set,
) -> Optional[Dict]:
    """Recursively build one level of the inbound JSX tree."""
    if component_file is None:
        return None

    rel_path = str(Path(component_file).relative_to(scan_root))
    key = (component_file, component_name)

    if key in visited:
        return {
            'name': component_name, 'file': rel_path, 'line': 0,
            'parents': [], 'is_cycle': True,
        }

    visited.add(key)

    line = 0
    export = symbol_table.find_export(component_name, component_file)
    if export:
        line = export.line

    if remaining_depth <= 0:
        visited.discard(key)
        return {
            'name': component_name, 'file': rel_path, 'line': line,
            'parents': [], 'is_cycle': False,
        }

    parent_refs = _find_jsx_parent_refs(
        component_name, component_file, symbol_table, scan_root
    )

    parent_nodes = []
    for item in parent_refs:
        if len(parent_nodes) >= _MAX_INBOUND_PARENTS:
            break
        parent_name, parent_file, jsx_line = item[0], item[1], item[2]
        props_text = item[3] if len(item) > 3 else None
        is_registry = item[4] if len(item) > 4 else False
        parent_node = _build_inbound_node(
            parent_name, parent_file, symbol_table, scan_root,
            remaining_depth - 1, visited,
        )
        if parent_node:
            parent_node['jsx_line'] = jsx_line
            parent_node['jsx_props'] = props_text
            if is_registry:
                parent_node['is_registry'] = True
            parent_nodes.append(parent_node)

    visited.discard(key)
    return {
        'name': component_name,
        'file': rel_path,
        'line': line,
        'parents': parent_nodes,
        'is_cycle': False,
    }


def _find_jsx_parent_refs(
    component_name: str,
    component_file: str,
    symbol_table: SymbolTable,
    scan_root: Path,
) -> List[tuple]:
    """Find all (parent_name, parent_file, jsx_line, props_text) that render <component_name />.

    Steps:
    1. Collect all "source files": the component's own file + any barrels that re-export it.
    2. Look up import_consumers for each source file to get importer files + local alias.
    3. Scan each importer for <local_name /> JSX nodes, walk up AST to find the enclosing
       component function name.
    """
    from .graph_resolver import resolve_import

    # Step 1 — collect direct file + re-exporting barrels
    source_files: Set[str] = {component_file}
    for fp, exports in symbol_table.exports.items():
        for exp in exports:
            if exp.name == component_name and exp.kind == 're-export' and exp.re_export_source:
                try:
                    resolved = resolve_import(exp.re_export_source, fp, str(scan_root))
                    if resolved and str(resolved) == component_file:
                        source_files.add(fp)
                except Exception:
                    pass

    # Step 2 — collect (importer_file → local_name) from import_consumers
    importers: Dict[str, str] = {}
    for src_file in source_files:
        for imp_file in symbol_table.import_consumers.get(src_file, {}).get(component_name, []):
            local_name = component_name
            for imp in symbol_table.imports.get(imp_file, []):
                if imp.resolved_file == src_file and imp.original_name == component_name:
                    local_name = imp.local_name or component_name
                    break
            importers[imp_file] = local_name

    # Step 3 — AST scan: find JSX usages + enclosing component
    results = []
    seen: Set = set()
    for imp_file, local_name in importers.items():
        try:
            root_node, source = reparse_file(imp_file)
            for jsx_node, jsx_line, props_text in _find_jsx_usages(root_node, source, local_name):
                parent_name = _find_enclosing_component(jsx_node, source)
                if parent_name:
                    dedup_key = (imp_file, parent_name, jsx_line)
                    if dedup_key not in seen:
                        seen.add(dedup_key)
                        results.append((parent_name, imp_file, jsx_line, props_text, False))
        except Exception:
            pass

    # Step 4 — Registry lookup: if component is lazily registered via loadRender lambda,
    # inject synthetic edges from every component that renders dynamic registry vars as JSX.
    scan = _get_registry_scan(symbol_table, scan_root)
    reg_entries = scan['registry_map'].get(component_name)
    if reg_entries:
        type_strs = [e[0] for e in reg_entries if e[0]]
        props_label = (
            f'via field registry  (type="{type_strs[0]}")'
            if type_strs else 'via field registry'
        )
        for parent_name, parent_file, jsx_line in scan['render_sites']:
            dedup_key = (parent_file, parent_name, jsx_line)
            if dedup_key not in seen:
                seen.add(dedup_key)
                results.append((parent_name, parent_file, jsx_line, props_label, True))

    return results


def _find_jsx_usages(root_node, source: bytes, component_name: str) -> List[tuple]:
    """Find every <component_name /> usage in a file.

    Returns [(jsx_node, line, props_text), ...].
    """
    usages = []

    def visit(node):
        if node.type in ('jsx_self_closing_element', 'jsx_opening_element'):
            for child in node.children:
                if child.type == 'identifier':
                    if _get_text(child, source) == component_name:
                        usages.append((
                            node,
                            node.start_point[0] + 1,
                            _extract_jsx_props(node, source),
                        ))
                    break  # identifier is always first non-punct child
        for child in node.children:
            visit(child)

    visit(root_node)
    return usages


def _find_enclosing_component(node, source: bytes) -> Optional[str]:
    """Walk up the AST from a JSX node to find the innermost enclosing React component.

    Returns the first PascalCase function/variable name in the ancestor chain.
    Handles: function declarations, arrow functions, forwardRef wrappers, class render().
    """
    current = node.parent
    while current is not None:
        # function ComponentName() { ... }
        if current.type == 'function_declaration':
            for child in current.children:
                if child.type == 'identifier':
                    name = _get_text(child, source)
                    if name and name[0].isupper():
                        return name
                    break

        # const ComponentName = (...) => ...  /  const X = forwardRef(...)
        elif current.type == 'variable_declarator':
            for child in current.children:
                if child.type == 'identifier':
                    name = _get_text(child, source)
                    if name and name[0].isupper():
                        return name
                    break

        # class render() — return class name instead
        elif current.type == 'method_definition':
            is_render = any(
                _get_text(c, source) == 'render'
                for c in current.children
                if c.type in ('property_identifier', 'identifier')
            )
            if is_render:
                cls = current.parent  # class_body
                if cls:
                    cls = cls.parent  # class_declaration
                if cls and cls.type == 'class_declaration':
                    for c in cls.children:
                        if c.type in ('type_identifier', 'identifier'):
                            return _get_text(c, source)

        current = current.parent

    return None


# ─── Registry-pattern lazy loading ───────────────────────────────────────────
# Resolves components loaded via:
#   registerField({ definition: { type: 'X' }, loadRender: () => import('...Comp').then(m => m.Comp) })
# so that --graph-direction in shows FieldRenderer → GoogleReviewsRender edges tagged [jsx-registry].

_REGISTRY_SCAN_CACHE: Dict = {}


def _get_registry_scan(symbol_table: SymbolTable, scan_root: Path) -> Dict:
    """Return cached registry scan results for scan_root (built once per scan root)."""
    key = str(scan_root)
    if key not in _REGISTRY_SCAN_CACHE:
        registry_map, registry_files = _build_field_registry_map(symbol_table, scan_root)
        # Expand: also include the module that DEFINES registerField.
        # Field files call registerField (imported from field-registry.ts), so
        # registry_files = {field files}. But consumers import getFieldLazyRender
        # from field-registry.ts, not from the individual field files.
        # _expand_registry_files adds field-registry.ts to the set.
        expanded = _expand_registry_files(symbol_table, registry_files)
        _REGISTRY_SCAN_CACHE[key] = {
            'registry_map': registry_map,
            'render_sites': _find_registry_render_components(
                symbol_table, scan_root, expanded
            ),
        }
    return _REGISTRY_SCAN_CACHE[key]


def _expand_registry_files(symbol_table: SymbolTable, registry_files: Set[str]) -> Set[str]:
    """
    For each registration file (where registerField is CALLED), find the module
    that DEFINES/EXPORTS registerField and add it to the set.

    Why: individual field files call `import { registerField } from './field-registry'`
    then do `registerField({...})`. So registry_files = field files.
    But consumers import getFieldLazyRender FROM field-registry.ts, not from field files.
    Without this expansion the import gate would reject the consumer.
    """
    result = set(registry_files)
    for reg_file in registry_files:
        for imp in symbol_table.imports.get(reg_file, []):
            name = imp.original_name or imp.local_name or ''
            if 'register' in name.lower() and imp.resolved_file:
                result.add(imp.resolved_file)
    return result


def _build_field_registry_map(symbol_table: SymbolTable, scan_root: Path):
    """
    Scan codebase for lazy-load registry calls:
      someRegister({ definition: { type: STRING }, loadRender: () => import(PATH).then(m => m.Comp) })
    Returns (registry_map, registry_files) where:
      registry_map:  {component_name: [(type_string, registry_file), ...]}
      registry_files: set of files containing registerX(...) calls
    """
    registry: Dict[str, List] = {}
    registry_files: Set[str] = set()
    # Use union of imports + exports: field registration files often have no exports
    all_files = set(symbol_table.exports.keys()) | set(symbol_table.imports.keys())
    for file_path in list(all_files):
        try:
            root, source = reparse_file(file_path)
            entries = _extract_lazy_register_calls(root, source)
            if entries:
                registry_files.add(file_path)
            for comp_name, type_str in entries:
                if comp_name not in registry:
                    registry[comp_name] = []
                registry[comp_name].append((type_str, file_path))
        except Exception:
            pass
    return registry, registry_files


def _extract_lazy_register_calls(root_node, source: bytes) -> List[tuple]:
    """
    Find call_expression nodes whose object argument contains BOTH
    a 'definition.type' string AND a 'loadRender' lambda with import().
    Returns [(component_name, type_string), ...]
    """
    entries = []

    def visit(node):
        if node.type == 'call_expression' and node.children:
            for child in node.children:
                if child.type == 'arguments':
                    for arg in child.children:
                        if arg.type == 'object':
                            entries.extend(_parse_lazy_register_object(arg, source))
        for child in node.children:
            visit(child)

    visit(root_node)
    return entries


def _parse_lazy_register_object(obj_node, source: bytes) -> List[tuple]:
    """
    Parse {definition: {type: STRING}, loadRender: LAMBDA, loadInput: LAMBDA, ...}.
    Matches ALL load* keys (loadRender, loadInput, loadEdit, loadFilter, etc.).
    Returns [(component_name, type_string), ...] — one entry per load* lambda found.
    """
    type_string = None
    load_comps: List[str] = []

    for child in obj_node.children:
        if child.type != 'pair':
            continue
        key_text = None
        for kc in child.children:
            if kc.type in ('property_identifier', 'identifier', 'string'):
                key_text = _get_text(kc, source).strip('"\'')
                break
        if not key_text:
            continue

        if key_text == 'definition':
            for vc in child.children:
                t = _extract_type_from_definition_node(vc, source)
                if t:
                    type_string = t
                    break

        elif key_text.startswith('load'):  # loadRender, loadInput, loadEdit, etc.
            for vc in child.children:
                name = _extract_comp_from_load_lambda(vc, source)
                if name:
                    load_comps.append(name)
                    break

    return [(comp_name, type_string or '') for comp_name in load_comps]


def _extract_type_from_definition_node(node, source: bytes) -> Optional[str]:
    """Find type: 'value' inside a {type: STRING} definition object node."""
    if node.type != 'object':
        return None
    for child in node.children:
        if child.type != 'pair':
            continue
        key = None
        val = None
        for pc in child.children:
            if pc.type in ('property_identifier', 'identifier', 'string') and key is None:
                key = _get_text(pc, source).strip('"\'')
            elif key == 'type' and pc.type in ('string', 'template_string'):
                val = _get_text(pc, source).strip('"\'`')
        if key == 'type' and val:
            return val
    return None


def _extract_comp_from_load_lambda(node, source: bytes) -> Optional[str]:
    """
    Extract component name from: () => import('./X/CompName').then(m => m.CompName)
    Falls back to import path basename if no .then() present.
    """
    text = _get_text(node, source)
    if 'import(' not in text:
        return None
    # Prefer: .then(m => m.ComponentName) — most explicit
    m = _re.search(r'\.then\s*\(\s*\w+\s*=>\s*\w+\.(\w+)', text)
    if m:
        return m.group(1)
    # Fallback: last path segment of import('...')
    m2 = _re.search(r"import\(['\"]([^'\"]+)['\"]\)", text)
    if m2:
        parts = m2.group(1).rstrip('/').split('/')
        basename = parts[-1].rsplit('.', 1)[0] if '.' in parts[-1] else parts[-1]
        if basename and basename[0].isupper():
            return basename
    return None


def _find_registry_render_components(
    symbol_table: SymbolTable,
    scan_root: Path,
    registry_files: Set[str],
) -> List[tuple]:
    """
    Find (parent_name, parent_file, jsx_line) for components that render a lazily-loaded
    registry component as JSX.

    Two-gate filter — eliminates false positives like data-table column components:
    1. File must have a direct import FROM one of the registry_files.
    2. The PascalCase variable must be assigned from a call to one of THOSE imported functions.

    Pattern:
      import { getFieldLazyRender } from './field-registry'   // imported from registry file
      const LazyRender = getFieldLazyRender(field.type)       // called specifically that fn
      return <LazyRender field={field} />                     // rendered as JSX
    """
    if not registry_files:
        return []

    consumers = []
    for file_path in list(symbol_table.exports.keys()):
        # Gate 1: collect functions imported directly from any registry file
        registry_callees: Set[str] = set()
        for imp in symbol_table.imports.get(file_path, []):
            if imp.resolved_file in registry_files and imp.local_name:
                registry_callees.add(imp.local_name)

        if not registry_callees:
            continue

        try:
            root, source = reparse_file(file_path)
            # Gate 2: only match PascalCase vars assigned from registry-imported functions
            dynamic_vars = _find_dynamic_component_vars(root, source, registry_callees)
            if not dynamic_vars:
                continue
            dyn_names = {name for name, _ in dynamic_vars}
            for var_name in dyn_names:
                for jsx_node, jsx_line, _props in _find_jsx_usages(root, source, var_name):
                    parent = _find_enclosing_component(jsx_node, source)
                    if parent:
                        consumers.append((parent, file_path, jsx_line))
        except Exception:
            pass
    return consumers


def _find_dynamic_component_vars(
    root_node,
    source: bytes,
    allowed_callees: Set[str],
) -> List[tuple]:
    """
    Find PascalCase variables assigned from a registry call AND used as JSX element names.

    Two assignment patterns are recognised:
      const LazyRender = getFieldLazyRender(x)                         // direct call
      const LazyRender = useMemo(() => getFieldLazyRender(x), [x])     // memo-wrapped

    allowed_callees: function names imported from the registry file (e.g. getFieldLazyRender).
    Returns [(var_name, assignment_line), ...]
    """
    _MEMO_WRAPPERS = frozenset({'useMemo', 'useCallback'})

    def _callee_name(call_node) -> Optional[str]:
        if not call_node.children:
            return None
        callee = call_node.children[0]
        if callee.type == 'identifier':
            return _get_text(callee, source)
        elif callee.type == 'member_expression':
            parts: List[str] = []
            _collect_member_parts(callee, source, parts)
            return parts[-1] if parts else None
        return None

    def _arrow_calls_registry(arrow_node) -> bool:
        """True if the arrow body directly calls a registry function (concise or block form)."""
        for child in arrow_node.children:
            # Concise body: () => registryFunc(x)
            if child.type == 'call_expression':
                if _callee_name(child) in allowed_callees:
                    return True
            # Block body: () => { return registryFunc(x) }
            elif child.type == 'statement_block':
                for stmt in child.children:
                    if stmt.type == 'return_statement':
                        for rc in stmt.children:
                            if rc.type == 'call_expression':
                                if _callee_name(rc) in allowed_callees:
                                    return True
        return False

    def _is_registry_call(call_node) -> bool:
        callee = _callee_name(call_node)
        # Direct: registryFunc(x)
        if callee in allowed_callees:
            return True
        # Memo-wrapped: useMemo(() => registryFunc(x), deps)
        if callee in _MEMO_WRAPPERS:
            for child in call_node.children:
                if child.type == 'arguments':
                    for arg in child.children:
                        if arg.type == 'arrow_function' and _arrow_calls_registry(arg):
                            return True
        return False

    assigned: Dict[str, int] = {}

    def find_assignments(node):
        if node.type == 'variable_declarator':
            name = None
            from_allowed_call = False
            for child in node.children:
                if child.type == 'identifier' and name is None:
                    name = _get_text(child, source)
                elif child.type == 'call_expression':
                    if _is_registry_call(child):
                        from_allowed_call = True
            if name and name[0].isupper() and from_allowed_call:
                assigned[name] = node.start_point[0] + 1
        for child in node.children:
            find_assignments(child)

    find_assignments(root_node)
    if not assigned:
        return []

    used_in_jsx: Set[str] = set()

    def find_jsx(node):
        if node.type in ('jsx_self_closing_element', 'jsx_opening_element'):
            for child in node.children:
                if child.type == 'identifier':
                    n = _get_text(child, source)
                    if n in assigned:
                        used_in_jsx.add(n)
                    break
        for child in node.children:
            find_jsx(child)

    find_jsx(root_node)
    return [(name, assigned[name]) for name in used_in_jsx]


def format_inbound_jsx_tree(result: Dict) -> str:
    """Format the inbound JSX tree with ← arrows showing render direction."""
    if result.get('error'):
        return f"\n  ⚠ {result['error']}\n"

    total = [0]
    def count(node):
        total[0] += 1
        for p in node.get('parents', []):
            count(p)
    count(result)

    lines = [
        f"\n{'═' * 60}",
        f"  INBOUND JSX TREE: {result['name']}",
        f"  Source: {result['file']}:{result['line']}",
        f"{'═' * 60}",
        f"  (← ParentComponent renders <{result['name']} />)",
        f"  Render sites found: {total[0] - 1}",
        "",
    ]

    def render(node, prefix="", is_last=True, depth=0):
        connector = "└── " if is_last else "├── "
        name = node['name']
        registry_tag = '  [jsx-registry]' if node.get('is_registry') else ''

        if depth == 0:
            lines.append(f"  {name}()  {node['file']}:{node['line']}")
        elif node.get('is_cycle'):
            lines.append(f"  {prefix}{connector}← {name}()  [CYCLE]")
        else:
            jsx_line = node.get('jsx_line', node.get('line', 0))
            loc = f"{node['file']}:{jsx_line}" if jsx_line else node['file']
            lines.append(f"  {prefix}{connector}← {name}()  {loc}{registry_tag}")

        child_prefix = prefix + ("    " if is_last else "│   ")

        if depth > 0 and not node.get('is_cycle'):
            props = node.get('jsx_props')
            lines.append(f"  {child_prefix}↳ {props}" if props else f"  {child_prefix}↳ (no props)")

        parents = node.get('parents', [])
        for i, p in enumerate(parents):
            render(p, child_prefix, i == len(parents) - 1, depth + 1)

    render(result)
    lines.append(f"\n{'═' * 60}")
    return '\n'.join(lines) + '\n'


# ─── Formatting ──────────────────────────────────────────────────────────────

def format_call_graph(result: Dict, max_depth_display: int = 10) -> str:
    """Format call graph as an indented tree."""
    if result.get('error'):
        return f"\n  ⚠ {result['error']}\n"

    # Count nodes
    total_internal = [0]
    total_cycles = [0]

    def count(node):
        if node.get('is_cycle'):
            total_cycles[0] += 1
        else:
            total_internal[0] += 1
        for child in node.get('calls', []):
            count(child)

    count(result)

    lines = [
        f"\n{'═' * 60}",
        f"  CALL GRAPH: {result['name']} ({result['file']})",
        f"{'═' * 60}",
        f"  Internal calls: {total_internal[0]}  Cycles: {total_cycles[0]}",
        f"  (builtins, React hooks, library utils filtered out)",
        "",
    ]

    def render_tree(node, prefix="", is_last=True, depth=0):
        if depth > max_depth_display:
            return

        connector = "└── " if is_last else "├── "
        name = node['name']

        if node.get('is_cycle'):
            tag = " [CYCLE]"
        elif node.get('is_jsx'):
            loc = f"{node['file']}:{node['line']}" if node.get('line') else node['file']
            tag = f"  {loc}  [jsx]"
        else:
            tag = f"  {node['file']}:{node['line']}" if node.get('line') else ""

        if depth == 0:
            lines.append(f"  {name}(){tag}")
        else:
            lines.append(f"  {prefix}{connector}{name}(){tag}")

        child_prefix = prefix + ("    " if is_last else "│   ")

        # Show JSX props inline, below the component line
        if depth > 0 and node.get('is_jsx') and node.get('jsx_props'):
            lines.append(f"  {child_prefix}↳ {node['jsx_props']}")

        children = node.get('calls', [])
        for i, child in enumerate(children):
            render_tree(child, child_prefix, i == len(children) - 1, depth + 1)

        truncated = node.get('truncated', 0)
        if truncated:
            lines.append(f"  {child_prefix}... +{truncated} more calls")
        jsx_truncated = node.get('jsx_truncated', 0)
        if jsx_truncated:
            lines.append(f"  {child_prefix}... +{jsx_truncated} more jsx")

    render_tree(result)

    lines.append(f"\n{'═' * 60}")
    return '\n'.join(lines) + '\n'
