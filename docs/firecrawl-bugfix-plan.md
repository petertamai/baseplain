# Firecrawl Bug Report — Fix Plan

## Root Cause Grouping

18 bugs collapse into 8 root causes. Fixing by root cause is more efficient than fixing bugs individually.

| Root Cause | Bugs | Files to Change |
|-----------|------|----------------|
| A. Mutations engine too narrow | #1, #2, #3 | `mutations.py` |
| B. Name-only cycle detection | #4 | `call_graph.py` |
| C. Re-export line numbers | #5 | `symbol_table.py` |
| D. AI artifacts too loose | #6 | `ai_artifacts.py` |
| E. Data flow scope/callback confusion | #7, #8, #17 | `data_flow.py` |
| F. Security audit entry points too narrow | #11 | `security_audit.py` |
| G. Dead exports false positives | #12, #13 | `dead_exports.py` |
| H. Class method + reference counting | #15, #16 | `call_graph.py`, `trace.py` |
| (Deferred) Callback/composition tracing | #10 | Needs type resolution — hard |
| (Deferred) --since extension filter | #14 | `diff_aware.py` — trivial but low priority |
| (Deferred) Redis sink labeling | #9 | `sink_registry.py` — trivial |

---

## Fix A: Mutations engine rewrite (Bugs #1, #2, #3) — CRITICAL

### The problem

`_extract_mutations()` in `mutations.py` only walks `call_expression` nodes looking for a narrow set of patterns: `.push()`, `.splice()`, `prisma.X.create()`, `setState()`, `fetch()`. It completely misses:

1. **Property assignments** — `slot.status = 'busy'`, `this.lastCreation = Date.now()`
2. **Event emissions** — `this.emit('event')`, `emitter.emit('event')`
3. **Redis/queue operations** — `redis.set()`, `redis.sadd()`, `queue.add()`
4. **Generic service calls** — `await saveCrawl()`, `await billScrapeJob()`
5. **Fabricated mutations** — reports mutations that don't exist at the claimed line (Bug #3)

### The fix

**Step 1: Add property assignment detection to `_extract_mutations()`**

Currently the function only checks `node.type == 'call_expression'`. Add a second branch for `assignment_expression`:

```python
def _extract_mutations(node, source, source_lines, mutations, seen):
    # EXISTING: call expressions
    if node.type == 'call_expression' and node.children:
        # ... existing logic ...

    # NEW: property assignments on reference types
    if node.type == 'assignment_expression':
        lhs = None
        for child in node.children:
            if child.type == 'member_expression':
                lhs = child
                break
            elif child.type == '=':
                break
        if lhs:
            parts = []
            _collect_member_parts(lhs, source, parts)
            line = node.start_point[0] + 1
            code = source_lines[line - 1].strip() if line <= len(source_lines) else ''
            # this.prop = value → STATE mutation
            if parts and parts[0] == 'this':
                key = (line, '.'.join(parts))
                if key not in seen:
                    seen.add(key)
                    mutations.append({
                        'type': 'state',
                        'target': 'this',
                        'method': f"{parts[-1]} = ...",
                        'line': line,
                        'code': code[:120],
                        'category': 'state',
                    })
            # param.prop = value → PARAMETER mutation (slot.status = 'busy')
            elif len(parts) >= 2:
                key = (line, '.'.join(parts))
                if key not in seen:
                    seen.add(key)
                    mutations.append({
                        'type': 'state',
                        'target': parts[0],
                        'method': f"{parts[-1]} = ...",
                        'line': line,
                        'code': code[:120],
                        'category': 'state',
                    })

    for child in node.children:
        _extract_mutations(child, source, source_lines, mutations, seen)
```

**Step 2: Add event emission detection to `_classify_member_call()`**

```python
# After existing state mutation checks, add:
# Event emissions: this.emit('event'), emitter.emit('event')
elif method == 'emit' and len(parts) >= 2:
    mutations.append({
        'type': 'event',
        'target': parts[0],
        'method': 'emit',
        'line': line,
        'code': code[:120],
        'category': 'state',  # emissions are observable side effects
    })
```

**Step 3: Expand the sink registry with Redis/Queue/HTTP patterns**

In `sink_registry.py`, add new ORM-like presets for infrastructure services:

```python
INFRA_PRESETS = {
    'redis': {
        'chain_markers': ['redis', 'redisClient', 'redisConnection', 'ioredis'],
        'write_methods': frozenset({
            'set', 'del', 'sadd', 'srem', 'hset', 'hdel', 'lpush', 'rpush',
            'zadd', 'zrem', 'incr', 'decr', 'expire', 'setex', 'psetex',
            'flushdb', 'flushall', 'rename',
        }),
        'read_methods': frozenset({
            'get', 'hget', 'hgetall', 'smembers', 'sismember', 'lrange',
            'zrange', 'zscore', 'exists', 'ttl', 'keys', 'scan',
        }),
    },
    'bullmq': {
        'chain_markers': ['queue', 'Queue', 'Worker'],
        'write_methods': frozenset({
            'add', 'addBulk', 'obliterate', 'drain', 'clean', 'pause', 'resume',
        }),
        'read_methods': frozenset({
            'getJob', 'getJobs', 'getJobCounts', 'getCompleted', 'getFailed',
        }),
    },
}
```

Then in `mutations.py` `_classify_member_call()`, after the DB chain check:

```python
# Redis/Queue operations (from infra presets)
if _reg:
    for infra_name, infra_preset in INFRA_PRESETS.items():
        if any(m in parts for m in infra_preset['chain_markers']):
            if method in infra_preset['write_methods']:
                mutations.append({...category: 'cache' if infra_name == 'redis' else 'state'})
            elif method in infra_preset['read_methods']:
                mutations.append({...category: 'read_only'})
            break
```

**Step 4: Fix fabricated mutations (Bug #3) — post-validation**

After collecting all mutations, validate each one:

```python
# At the end of analyze_mutations(), before returning:
validated = []
for m in mutations:
    idx = m['line'] - 1
    if 0 <= idx < len(source_lines):
        actual_line = source_lines[idx]
        # Check that the claimed target/method appears on the actual line
        target_key = m['method'].split(' =')[0] if '=' in m['method'] else m['method']
        if target_key.rstrip('()') in actual_line or m['target'] in actual_line:
            validated.append(m)
        # else: silently drop fabricated mutations
    else:
        validated.append(m)  # keep if line is out of range (edge case)
mutations = validated
```

**Step 5: Add new categories to format_mutations()**

Add formatting for new categories: `event` (emissions), `cache` (Redis), `queue` (BullMQ).

### Estimated changes
- `mutations.py`: ~80 lines added/modified
- `sink_registry.py`: ~30 lines (INFRA_PRESETS)
- `format_mutations` in mutations.py: ~10 lines

---

## Fix B: Cycle detection uses qualified names (Bug #4)

### The problem

`_build_node()` in `call_graph.py` detects cycles using `key = (file_path, func_name)`. When `waitForJob` calls `scrapeQueue.waitForJob()`, the cycle check sees func_name `waitForJob` in both cases and flags a false cycle.

### The fix

In `_extract_calls_in_function()`, when a call is a member expression (`obj.method()`), the `call_name` is already `scrapeQueue.waitForJob`. The cycle detection in `_build_node()` should compare the FULL call name against the current function:

```python
# In _build_node(), the cycle check:
if key in visited:
    return {...'is_cycle': True}

# The issue: key = (file_path, func_name) where func_name = 'waitForJob'
# But the call is resolved as (resolved_file, 'waitForJob') — same name, different file is OK
# The problem is when resolved_file == current file AND resolved_name == func_name

# Fix: before the cycle check, skip if the call is a member expression
# and the resolution points to the SAME function in the SAME file
```

Actually, the real fix is simpler. The cycle detection already uses `(file_path, func_name)` as key. The issue is that `_resolve_call('waitForJob', ...)` resolves to the SAME file's export because `waitForJob` IS exported from that file. But it's calling `scrapeQueue.waitForJob()` which is a DIFFERENT function.

The fix: in `_extract_calls_in_function()`, when a call is a member expression and the last part matches the current function name, DON'T strip the object prefix. Keep the full qualified name so it resolves differently:

```python
# In the call resolution loop in _build_node():
resolved = _resolve_call(call_name, actual_file, symbol_table)
if not resolved and '.' in call_name:
    # Only try the short name if the full name didn't resolve
    short_name = call_name.split('.')[-1]
    # BUT: skip if short_name == current func_name (would be false self-recursion)
    if short_name != func_name:
        resolved = _resolve_call(short_name, actual_file, symbol_table)
```

### Estimated changes
- `call_graph.py`: ~5 lines modified in `_build_node()`

---

## Fix C: Re-export line numbers (Bug #5)

### The problem

`export { setValue, getValue }` at line 121 reports both functions at line 121. The actual definitions are at lines 62 and 92.

### The fix

We already have `_find_commonjs_definition()` for CommonJS. Extend the approach to ES module re-exports.

In `_process_export_statement()` in `symbol_table.py`, when handling `export_clause` (the re-export case) WITHOUT a source specifier (same-file re-export):

```python
elif child.type == 'export_clause':
    re_export_source = None
    for sibling in node.children:
        if sibling.type == 'string':
            re_export_source = _get_text(sibling, source).strip('"\'')
            break

    if re_export_source is None:
        # Same-file re-export: export { foo, bar }
        # Resolve each name to its actual definition line
        source_lines = source.decode('utf8', errors='ignore').split('\n')

    for spec in child.children:
        if spec.type == 'export_specifier':
            # ... get name ...
            if re_export_source is None:
                # Find actual definition line within this file
                def_line, kind = _find_commonjs_definition(source_lines, exported)
                actual_line = def_line or line
            else:
                actual_line = line
            exports.append(ExportedSymbol(
                name=exported, file=file_path, kind='re-export' if re_export_source else kind,
                line=actual_line, re_export_source=re_export_source,
            ))
```

### Estimated changes
- `symbol_table.py`: ~15 lines modified in `_process_export_statement()`

---

## Fix D: AI artifacts stricter matching (Bug #6)

### The problem

Any `{ name: "string" }` is classified as a tool. Country lists, BigQuery columns, config objects all match.

### The fix

Require at least TWO of these markers to classify as a tool declaration:
1. `name:` key with string value
2. `description:` key with string value
3. `parameters:` or `inputSchema:` or `input_schema:` key
4. `type: "function"` or `type: "tool"`

```python
def _extract_tool_declarations(file_path: str) -> List[Dict]:
    tools = []
    with open(file_path, 'r', ...) as f:
        content = f.read()

    # Find blocks that have BOTH name AND (description OR parameters/inputSchema)
    # This eliminates country lists, column definitions, config objects
    
    # Strategy: find all name: "..." occurrences, then check if nearby
    # lines (within 10 lines) have description: or parameters: or inputSchema:
    lines = content.split('\n')
    for i, line in enumerate(lines):
        name_m = re.search(r'(?:name|functionName)\s*:\s*["\']([a-zA-Z_]\w*)["\']', line)
        if not name_m:
            continue
        
        # Check surrounding 10 lines for tool markers
        window = '\n'.join(lines[max(0, i-5):i+10])
        has_desc = bool(re.search(r'description\s*:', window))
        has_params = bool(re.search(r'(?:parameters|inputSchema|input_schema)\s*:', window))
        has_type = bool(re.search(r'type\s*:\s*["\'](?:function|tool)', window))
        
        marker_count = sum([has_desc, has_params, has_type])
        if marker_count >= 1 and (has_params or has_type):
            # Likely a real tool declaration
            name = name_m.group(1)
            desc = ''
            desc_m = re.search(r'description\s*:\s*["\'](.+?)["\']', window)
            if desc_m:
                desc = desc_m.group(1)[:80]
            tools.append({'name': name, 'description': desc})
```

Also add an exclusion for known data patterns:
```python
# Skip files that are clearly data tables
if any(skip in file_path.lower() for skip in ['country', 'locale', 'timezone', 'currency']):
    return []
```

### Estimated changes
- `ai_artifacts.py`: ~40 lines modified in `_extract_tool_declarations()`

---

## Fix E: Data flow scope + guard clause + undefined (Bugs #7, #8, #17)

### Bug #7 — Type annotation confused with runtime parameter

**The problem:** `(page: any, url: string, options: any) => Promise<any>` — the `url` in a type signature is treated as a function parameter.

**The fix:** In `_find_source()` in `data_flow.py`, when checking if the variable is a parameter, verify it's in actual `formal_parameters`, not inside a `type_annotation` node:

```python
def _find_source(func_node, source, var_name):
    for child in func_node.children:
        if child.type == 'formal_parameters':
            # Check each parameter — skip if it's inside a type annotation
            for param in child.children:
                if param.type in ('required_parameter', 'optional_parameter'):
                    # The identifier is the param name, NOT the type
                    param_name = _find_child_text(param, 'identifier', source)
                    if param_name == var_name:
                        return {'line': ..., 'type': 'parameter', 'trust': 'untrusted'}
                    # Also check if var_name appears in the type annotation only
                    for sub in param.children:
                        if sub.type == 'type_annotation':
                            type_text = _get_text(sub, source)
                            if var_name in type_text:
                                # It's in the TYPE, not the param name — skip
                                pass
```

Also: before declaring a parameter source, check that `var_name` is actually one of the function's parameter NAMES, not just appearing somewhere in the parameter list text.

### Bug #8 — Guard clause misclassification

**The problem:** `if (Array.isArray(x)) { ... return error ... }` classified as "guard clause that returns on fail". Actually, the return is nested inside a loop inside the if.

**The fix:** In `_check_validation()` in `data_flow.py`, only classify as guard clause if the DIRECT child block has a return:

```python
# Current: checks if 'return' appears anywhere in the if block text
# Fix: check if the if block's DIRECT first-level statements include return/throw
if block.type == 'statement_block':
    for stmt in block.children:
        if stmt.type in ('return_statement', 'throw_statement'):
            has_return = True
            break
    # Don't count returns inside nested if/for/while blocks
```

### Bug #17 — `url: undefined` treated as derivation

**The fix:** In `_process_declarator()` in `data_flow.py`, check if the value assigned to the tracked variable is `undefined` or `null`:

```python
# After getting rhs_text:
if var_name in rhs_text:
    # Check if the specific mention is `varname: undefined` or `varname: null`
    if re.search(rf'\b{re.escape(var_name)}\s*:\s*(?:undefined|null)\b', rhs_text):
        # Data REMOVAL, not derivation — skip this transform
        return
```

### Estimated changes
- `data_flow.py`: ~30 lines across 3 functions

---

## Fix F: Security audit broader entry point discovery (Bug #11)

### The problem

Only finds 2 of 5+ entry points. Misses worker files with their own Express instances.

### The fix

Add a SECOND pass in `_discover_entry_points()` that scans ALL files (not just route files) for:

```python
# After the existing route-based discovery, add:
# Broad discovery: find ALL files with req.body/req.files that
# weren't already found via route file matching
if scope in ('all', 'api'):
    for file_path in all_files:
        if file_path in seen_files:
            continue
        rel = str(Path(file_path).relative_to(scan_root))
        
        try:
            with open(file_path, 'r', ...) as f:
                content = f.read(30000)
        except:
            continue
        
        # Check for Express app creation or router usage
        has_express = ('express()' in content or 'Router()' in content or
                       'app.post(' in content or 'app.get(' in content or
                       'router.post(' in content or 'router.get(' in content)
        
        if not has_express:
            continue
        
        # Found an Express handler file — scan for input patterns
        # (same logic as the route-based scan)
```

This catches worker files that create their own Express apps.

### Estimated changes
- `security_audit.py`: ~25 lines in `_discover_entry_points()`

---

## Fix G: Dead exports false positives (Bugs #12, #13)

### Bug #12 — `.d.ts` ambient declarations

**The fix:** Skip `.d.ts` files entirely:

```python
# In find_dead_exports(), at the start of the file loop:
if file_path.endswith('.d.ts'):
    total_exports += len(exports)
    continue
```

1 line.

### Bug #13 — Structurally-embedded types

**The problem:** `HAREntry` is used as `entries: HAREntry[]` inside `HARLog`, which IS imported. But `HAREntry` itself is never directly imported.

**The fix:** After the initial dead export scan, do a second pass: for each dead TYPE export, check if it's referenced in any NON-dead type in the same file:

```python
# After initial dead export collection:
# Second pass: remove types that are structurally referenced by live types
if dead:
    # Build set of live export names per file
    live_by_file = {}
    for file_path, exports in symbol_table.exports.items():
        dead_names = set(d['name'] for d in dead if d['abs_file'] == file_path)
        live_names = set(e.name for e in exports if e.name not in dead_names)
        if live_names:
            live_by_file[file_path] = live_names

    # For each dead type, check if any live type in same file references it
    structural_refs = set()
    for d in dead:
        if not d['is_type']:
            continue
        file_path = d['abs_file']
        live_names = live_by_file.get(file_path, set())
        if not live_names:
            continue
        # Read the file and check if any live type uses this dead type
        try:
            with open(file_path, 'r', ...) as f:
                content = f.read()
            # Check: does a live type reference this dead type?
            for live_name in live_names:
                # Find the live type's definition and check if it mentions the dead type
                pattern = re.compile(
                    rf'(?:interface|type)\s+{re.escape(live_name)}\b.*?\}}',
                    re.DOTALL
                )
                m = pattern.search(content)
                if m and d['name'] in m.group(0):
                    structural_refs.add((d['abs_file'], d['name']))
                    break
        except:
            continue

    dead = [d for d in dead if (d['abs_file'], d['name']) not in structural_refs]
```

### Estimated changes
- `dead_exports.py`: 1 line (`.d.ts` skip) + ~30 lines (structural refs)

---

## Fix H: Class methods + reference counting (Bugs #15, #16)

### Bug #15 — Static/private class methods not followed

**The problem:** `MetricsCollector.collectAllMetrics()` not resolved to the class body.

**The fix:** In `_resolve_call()` in `call_graph.py`, add class method resolution:

```python
# After existing checks, add:
# Class static method: ClassName.method()
if '.' in call_name:
    parts = call_name.split('.')
    class_name = parts[0]
    method_name = parts[-1]
    
    # Check if class_name is defined in the current file
    # (not imported — it's a local class)
    for exp in symbol_table.exports.get(in_file, []):
        if exp.name == class_name and exp.kind == 'class':
            # Resolve to the class's method within the same file
            return (in_file, method_name)
    
    # Also check for non-exported classes (local to the file)
    # Use _find_function_node which already handles method_definition
```

### Bug #16 — Reference undercounting

**The problem:** Multiple calls in the same file counted as 1.

This is actually working correctly in the code — `extract_references()` returns ALL references. The undercount is likely due to the reference extraction stopping at import/export declarations (skipping them). If a symbol appears as BOTH an import AND a call in the same file, the import is skipped.

**The fix:** Verify that `extract_references()` counts all identifier occurrences. The `_classify_reference_context()` function returns `None` for `import_specifier` — these are correctly excluded. But the reference counter should still count multiple calls in the same scope.

Check if the issue is in `trace.py`'s `add_step` which uses `seen_locations = set()` keyed by `(file, line)`. Multiple calls on DIFFERENT lines should be counted, but multiple references on the SAME line (e.g., used twice in one expression) would be deduplicated. This is probably acceptable.

The actual gap might be: the trace/impact report counts "X files, Y references" where Y only counts references found by `extract_references()`, not raw occurrences. Some occurrences may be inside unreachable branches or nested functions that the AST walker doesn't enter.

### Estimated changes
- `call_graph.py`: ~15 lines for class method resolution
- `trace.py`: ~5 lines (verify counting logic)

---

## Implementation Sequence

### Batch 1: Quick wins (1 hour, fixes 6 bugs)
| Bug | Fix | Lines | File |
|-----|-----|-------|------|
| #3 | Post-validate mutations against actual source line | ~15 | mutations.py |
| #4 | Skip member-expression calls in cycle self-check | ~5 | call_graph.py |
| #5 | Resolve same-file re-exports to definition line | ~15 | symbol_table.py |
| #12 | Skip `.d.ts` files in dead exports | ~1 | dead_exports.py |
| #17 | Skip `var: undefined` as data removal | ~5 | data_flow.py |
| #8 | Guard clause only if direct return in if block | ~10 | data_flow.py |

### Batch 2: Mutations engine expansion (fixes 2 bugs, highest impact)
| Bug | Fix | Lines | File |
|-----|-----|-------|------|
| #1+#2 | Property assignment detection | ~40 | mutations.py |
| #1+#2 | Event emission detection | ~10 | mutations.py |
| #1+#2 | Redis/Queue infrastructure presets | ~30 | sink_registry.py |
| #1+#2 | Format new mutation categories | ~10 | mutations.py |

### Batch 3: Medium fixes (fixes 5 bugs)
| Bug | Fix | Lines | File |
|-----|-----|-------|------|
| #6 | Require parameters/inputSchema for tool classification | ~40 | ai_artifacts.py |
| #11 | Broad Express handler discovery | ~25 | security_audit.py |
| #13 | Structural type reference check | ~30 | dead_exports.py |
| #15 | Class static method resolution | ~15 | call_graph.py |
| #7 | Type annotation vs runtime parameter | ~15 | data_flow.py |

### Batch 4: Deferred (not in this pass)
| Bug | Why deferred |
|-----|-------------|
| #10 | Requires type resolution through typed parameters — architectural change |
| #14 | Trivial but low impact (add note about excluded extensions) |
| #9 | Trivial (add 'redis' as separate sink category label) |
| #16 | Needs investigation — may be working correctly for unique-line counting |
| #18 | Not a tool bug — codebase issue |

---

## Expected Impact

| Feature | Before | After (estimated) |
|---------|--------|-------------------|
| Mutations (processJob) | "NONE (pure function)" | ~12 mutations detected |
| Mutations (acquireTab) | 3 of 17 (18%) | ~14 of 17 (82%) |
| Fabricated mutations | Present | Eliminated |
| False cycles (call-graph) | `waitForJob [CYCLE]` | Correctly resolved as separate function |
| Re-export line numbers | Both at line 121 | `setValue` at 62, `getValue` at 92 |
| AI artifacts | 223 "tools" (20 real) | ~20-25 tools |
| Data flow (type annotations) | Type sig confused with param | Correctly skipped |
| Dead exports (.d.ts) | 9 false positives | 0 |
| Dead exports (structural) | ~15 false positives | ~0 |
| Security audit entry points | 2 | ~5+ |

### Total bugs fixed: 14 of 18
### Deferred: 4 (Bug #9, #10, #14, #16 — low priority or needs architecture work)
