# Tenant Isolation Checker — Implementation Plan

## What It Solves

IDOR (Insecure Direct Object Reference) bugs where a route handler authenticates the user but fails to scope database queries to that user's tenant. The bug is invisible to TypeScript, tests, and code review:

```ts
// Looks protected. Is a complete data breach.
export async function PUT(request, { params }) {
  const user = await getCurrentUser()        // ✅ auth called
  if (!user) return 401                      // ✅ auth checked
  await prisma.card.update({
    where: { id: params.cardId },            // ❌ no userId — any user edits any card
    data: await request.json(),
  })
}
```

---

## File Structure

### New file

**`baseplain_lib/tenant_isolation.py`** — the analysis module

### Modified files

- `baseplain` (main script) — import, argparse flags, dispatch block
- `.baseplain/tenant.yaml` (per-project, user-created) — config

---

## 1. Public API

```python
def analyze_tenant_isolation(
    symbol_table: SymbolTable,
    scan_root: Path,
    config_path: Optional[Path] = None,
) -> Dict:
    """
    Returns:
        {
            'handlers_scanned': int,
            'critical': List[HandlerFinding],
            'high': List[HandlerFinding],
            'warnings': List[HandlerFinding],
            'passed_count': int,
            'config_path': str,
        }
    """

def format_tenant_isolation(result: Dict) -> str: ...
```

`HandlerFinding`:
```python
{
    'severity': str,           # CRITICAL | HIGH | WARNING | SAFE | UNVERIFIABLE
    'file': str,               # absolute path
    'rel_file': str,
    'handler': str,            # function name
    'handler_line': int,
    'http_method': str,        # GET|POST|PUT|DELETE|PATCH|<unknown>
    'auth': Optional[Dict],    # {'func': str, 'anchor': str, 'line': int, 'scope': str}
    'queries': List[QueryInfo],
    'issue': str,
    'fix_hint': str,
}
```

`QueryInfo`:
```python
{
    'line': int,
    'model': str,
    'method': str,
    'risk': str,              # WRITE | READ
    'where_text': str,        # raw text of WHERE value, '' if absent
    'anchor_present': bool,
    'safe_pattern': Optional[str],  # 'pre_validated'|'self_ref'|'anchor_in_data'|'exempt_model'
}
```

---

## 2. Key Functions and Signatures

### Config
```python
def _load_tenant_config(scan_root: Path, config_path: Optional[Path] = None) -> Dict
```
Returns normalized dict. PyYAML if available, minimal fallback otherwise.

### Handler Discovery
```python
def _discover_handlers(
    symbol_table: SymbolTable,
    scan_root: Path,
    reg: SinkRegistry,
) -> List[Dict]
```
Reuse `_discover_entry_points` logic from `security_audit.py`. Scan ALL http methods (not just writes — GET can leak data). Returns `{'file', 'rel_file', 'handler', 'handler_line', 'http_method'}`.

### Phase 1 — Anchor Extraction
```python
def _extract_anchors(func_node, source_bytes: bytes, config: Dict) -> Dict
```
Returns:
```python
{
    'anchors': Set[str],          # all variable names that hold tenant ID
    'auth_line': int,
    'auth_func': str,
    'anchor_path': str,           # e.g. 'user.id'
    'scope': str,                 # '' | 'ADMIN_EXEMPT'
    'alias_map': Dict[str, str],  # alias -> canonical path
}
```

### Alias Tracking
```python
def _build_alias_map(
    func_node, source_bytes: bytes,
    anchor_path: str,     # e.g. 'user.id'
    initial_var: str,     # e.g. 'user'
) -> Set[str]
```
Iteratively expands anchor set by walking `lexical_declaration`/`variable_declaration` nodes. Handles:
- `const userId = user.id` → adds `userId`
- `const { id } = user` → adds `id`
- `const { id: uid } = user` → adds `uid`

Use `_collect_statements` from `data_flow.py` to walk statements in source order.

### Phase 2 — ORM Query Collection
```python
def _collect_orm_queries(func_node, source_bytes: bytes, config: Dict) -> List[QueryInfo]
```
Finds `call_expression` nodes matching `prisma.<model>.<method>()`. Extracts:
- `model` from `member_expression` parts[1]
- `method` from parts[2]
- `where_text` from WHERE clause via `_extract_where_text`
- `risk`: WRITE if method in `{update, updateMany, delete, deleteMany, upsert, upsertMany}`, else READ

### WHERE Clause Extraction
```python
def _extract_where_text(call_node, source_bytes: bytes) -> str
```
**Tree-sitter node structure** for `prisma.card.update({ where: { id: cardId }, data: {...} })`:
```
call_expression
  member_expression          ← callee
  arguments
    object                   ← first argument
      pair                   ← key: value
        property_identifier  ← "where"
        object               ← { id: cardId }
      pair
        property_identifier  ← "data"
        ...
```
Walk: `call_expression → arguments → (first object) → pair children → find pair where key == 'where' → return _get_text(value_node)`.

### Phase 3 — Classification
```python
def _classify_handler(
    anchors: Dict,
    queries: List[QueryInfo],
    config: Dict,
) -> Tuple[str, str, str]   # (severity, issue, fix_hint)
```

Classification logic (sequential — first match wins):
1. No auth call found + has ORM queries → CRITICAL "No auth in handler"
2. ADMIN_EXEMPT scope → skip all checks, return SAFE
3. No ORM queries → SAFE "No database operations"
4. Auth called but anchor never used in any query → WARNING "Auth present but provides no data scoping"
5. WRITE query without anchor in WHERE, not pre-validated → CRITICAL
6. READ query without anchor in WHERE → HIGH
7. All queries have anchor or safe_pattern → SAFE

**Pre-validation detection** (sequential scan, not post-processing):
```python
running_validated = set()
for q in queries:
    if q['risk'] == 'READ' and q['anchor_present'] and q['method'] in READ_VALIDATES:
        running_validated.add(q['model'])
    elif q['risk'] == 'WRITE' and not q['anchor_present']:
        if q['model'] in running_validated:
            q['safe_pattern'] = 'pre_validated'
```
Where `READ_VALIDATES = {'findFirst', 'findFirstOrThrow', 'findUnique', 'findUniqueOrThrow'}`.

### Phase 4 — Multi-hop Tracing
```python
def _trace_into_callee(
    call_name: str,
    call_args: List[str],
    anchor_args: Set[str],
    in_file: str,
    symbol_table: SymbolTable,
    scan_root: Path,
    config: Dict,
    depth: int,
    visited: Set[Tuple[str, str]],
) -> Optional[Dict]
```

**Algorithm:**
1. `_resolve_call(call_name, in_file, symbol_table)` → `(callee_file, callee_name)` or None
2. If None → return `{'severity': 'UNVERIFIABLE', 'issue': f'Anchor passed to {call_name} — cannot verify tenant scoping'}`
3. `reparse_file(callee_file)` → parse
4. `_find_function_node(root, src, callee_name)` → func_node
5. `_get_param_names(func_node, src)` → param name list
6. Map: find which arg index contains the anchor → get param name at that index → add to anchors
7. Re-run Phases 1-3 on callee with remapped anchors

```python
def _calls_passing_anchor(
    func_node, source_bytes: bytes, anchors: Set[str],
) -> List[Tuple[str, int, List[str]]]  # (call_name, line, arg_texts)
```
Walk `call_expression` nodes. Get arg texts. If any arg text matches or contains any anchor → include.

```python
def _get_call_arg_texts(call_node, source_bytes: bytes) -> List[str]
def _get_param_names(func_node, source_bytes: bytes) -> List[str]
```

---

## 3. Safe Pattern Rules

| Pattern | Condition | Treatment |
|---|---|---|
| Pre-validated ID | findFirst/findUnique WITH anchor preceding WRITE | `safe_pattern = 'pre_validated'` |
| Self-referential | `prisma.user.*` where WHERE key = anchor leaf (e.g., `id` of `user.id`) | `safe_pattern = 'self_ref'` |
| Anchor in data | `create`/`createMany` with anchor in `data` clause | `safe_pattern = 'anchor_in_data'` |
| Exempt model | model in `config['exempt_models']` | `safe_pattern = 'exempt_model'` |
| Admin exempt | `requireAdmin()` called | ADMIN_EXEMPT scope, skip handler |
| RLS middleware | `config['rls_middleware'] = true` | Downgrade to INFO |

---

## 4. Config Loading

```python
_DEFAULT_CONFIG = {
    'auth_functions': [
        {'name': 'getCurrentUser', 'anchor': 'user.id', 'scope': ''},
        {'name': 'auth.api.getSession', 'anchor': 'session.user.id', 'scope': ''},
        {'name': 'requireAdmin', 'anchor': 'user.id', 'scope': 'ADMIN_EXEMPT'},
        {'name': 'getCurrentMember', 'anchor': 'member.userId', 'scope': ''},
    ],
    'ownership_fields': {},    # model -> field name, e.g. {'card': 'userId'}
    'exempt_models': ['plan', 'theme', 'package_feature'],
    'rls_middleware': False,
    'trace_depth': 3,
}
```

Config search order:
1. `config_path` if provided
2. `scan_root/.baseplain/tenant.yaml`
3. `scan_root/.baseplain/tenant.yml`
4. `scan_root.parent/.baseplain/tenant.yaml`

Use `yaml.safe_load` if PyYAML available. If not: implement minimal YAML parser for the simple flat + list-of-dict structure (same pattern as `SinkRegistry._parse_simple_yaml`).

### tenant.yaml format

```yaml
auth_functions:
  - name: getCurrentUser
    anchor: user.id
  - name: auth.api.getSession
    anchor: session.user.id
  - name: requireAdmin
    anchor: user.id
    scope: ADMIN_EXEMPT

ownership_fields:
  card: userId
  form_submission: user_id

exempt_models:
  - plan
  - theme

rls_middleware: false
trace_depth: 3
```

---

## 5. Integration into main `baseplain`

### 5a. Import (line ~58, inside `try:` block)
```python
from baseplain_lib.tenant_isolation import (
    analyze_tenant_isolation, format_tenant_isolation,
)
```

### 5b. Argparse (after `--critical-only`)
```python
analysis_group.add_argument(
    '--tenant-isolation',
    action='store_true',
    default=False,
    help='Check route handlers for IDOR/tenant isolation bugs',
)
analysis_group.add_argument(
    '--tenant-config',
    type=str,
    default=None,
    metavar='PATH',
    help='Path to tenant.yaml config (default: .baseplain/tenant.yaml)',
)
```

### 5c. `needs_advanced` guard
Add `args.tenant_isolation` to the `any([...])` list.

### 5d. `needs_symtable` guard
Add `args.tenant_isolation` to the `any([...])` list.

### 5e. Dispatch block (after `if args.security_audit:` block)
```python
if args.tenant_isolation:
    ti_config_path = Path(args.tenant_config) if args.tenant_config else None
    ti_result = analyze_tenant_isolation(
        symbol_table, scan_root,
        config_path=ti_config_path,
    )
    analysis_output += format_tenant_isolation(ti_result)
```

### 5f. Solo-feature flag
Add `args.tenant_isolation` to the `or` chain that sets `solo_feature = True`.

---

## 6. Output Format

```
════════════════════════════════════════════════════════════
  TENANT ISOLATION REPORT
════════════════════════════════════════════════════════════
  Handlers scanned: 47
  Issues: 3 CRITICAL  2 HIGH  5 WARNING
  Config: .baseplain/tenant.yaml

  ────────────────────────────────────────────────────────
  CRITICAL (3)
  ────────────────────────────────────────────────────────

  [C1] app/api/cards/[cardId]/route.ts:34 — PUT
       Auth:    getCurrentUser() → user.id (line 12)
       Query:   prisma.card.update() at :45 [WRITE]
       WHERE:   { id: params.cardId }
       MISSING: user.id not in WHERE clause
       Fix:     where: { id: params.cardId, userId: user.id }

  ────────────────────────────────────────────────────────
  HIGH (2)
  ────────────────────────────────────────────────────────

  [H1] app/api/fields/route.ts:18 — GET
       Auth:    getCurrentUser() → user.id (line 8)
       Query:   prisma.field.findMany() at :22 [READ]
       WHERE:   { cardId: params.cardId }
       MISSING: user.id not in WHERE

  ────────────────────────────────────────────────────────
  WARNING (5)
  ────────────────────────────────────────────────────────

  [W1] app/api/webhooks/route.ts:67 — DELETE
       Auth:    getCurrentUser() called (line 55)
       Issue:   user.id never used in any query — auth provides no data scoping

  ════════════════════════════════════════════════════════
  RESULT: 3 CRITICAL, 2 HIGH, 5 WARNING. 39 handlers passed.
  ════════════════════════════════════════════════════════
```

---

## 7. Edge Cases

### Skip unconditionally
- Test files: `__test`, `.test.`, `.spec.`, `.d.ts`
- Handlers with no ORM calls and no auth call
- Models in `exempt_models`
- Handlers with `requireAdmin()` → ADMIN_EXEMPT

### $transaction blocks
Prisma `$transaction(async (tx) => { ... })` — the callback body is an `arrow_function`. `_collect_statements` skips nested functions by default. For tenant isolation: detect `$transaction` call_expression and explicitly recurse into its first arrow_function argument. The `tx` variable is the prisma client — treat `tx.<model>.<method>()` same as `prisma.<model>.<method>()`.

### UNVERIFIABLE
Anchor is passed to a function that cannot be resolved (external package, dynamic call, unresolvable import). Do NOT mark as SAFE. Emit UNVERIFIABLE finding: `"Anchor passed to X() — cannot verify tenant scoping inside callee"`. This is a signal to manually review.

### Anchor substring matching
When checking `anchor_present` in WHERE text, use substring check:
```python
anchor_present = any(a in where_text for a in anchors)
```
This catches `{ userId: user.id }` on either `userId` or `user.id`.

Do NOT use word-boundary regex — `userId` inside `{ userId: id }` should match. Intentionally loose to minimize false negatives.

### URL params in WHERE
`where: { id: params.cardId }` without userId — this is the IDOR bug pattern. Do NOT suppress based on URL params being "validated elsewhere". URL params are attacker-controlled. Only suppress if the model's ownership was validated by a prior read query in the same handler.

### Multi-line Prisma calls
Tree-sitter AST is line-agnostic — the WHERE clause extraction works correctly regardless of line breaks. Report `line = call_node.start_point[0] + 1`.

### TypeScript type assertions
`where: { id: cardId as string }` — `type_assertion` node in tree-sitter. `_get_text` on the full node includes the cast text. Substring matching still works.

---

## 8. Implementation Sequence

1. `_load_tenant_config` + `_parse_tenant_yaml` (PyYAML with fallback)
2. `_extract_where_text` — the AST-intensive core. Test against both single-line and multi-line Prisma calls before proceeding.
3. `_collect_orm_queries` — Prisma `call_expression` detection + WHERE extraction + risk tier
4. `_extract_anchors` + `_build_alias_map` — Phase 1
5. `_classify_handler` with all safe-pattern suppressions — Phase 3
6. `_discover_handlers` — reuse from `security_audit.py`
7. Assemble `analyze_tenant_isolation` top-level function (Phases 1-3 only first)
8. `format_tenant_isolation`
9. Wire into `baseplain` main script — verify end-to-end on BXFlow
10. Phase 4: `_calls_passing_anchor`, `_trace_into_callee`, `_get_param_names`

Validate Phase 4 separately on the specific example in the spec (route.ts → card-service.ts) before merging.
