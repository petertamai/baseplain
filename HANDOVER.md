# Baseplain — Session Handover Report

**Date:** 2026-04-15
**Session duration:** Full day (12+ hours)
**Codebase tested against:** BXFlow — 1,830-file Next.js/TypeScript project at `/Users/piotr/Desktop/NextVirtugoV2/bxflow/src`

---

## What is Baseplain

A Python CLI static analysis tool for TypeScript/TSX codebases. Built on `tree-sitter-typescript`. Parses every file into an AST, builds a cross-file symbol table, and provides 18+ analysis features on top of it.

**Purpose:** Give an LLM or developer the complete structural, contractual, and behavioral picture of a large TypeScript codebase in seconds. One command replaces 15+ minutes of manual file reading.

**Location:** `/Users/piotr/Desktop/Baseplain/`
**Globally accessible:** `baseplain` (added to PATH via `~/.zshrc`)
**GitHub:** `petertamai/baseplain` (private, branch `main`)
**Python:** `/Users/piotr/miniconda3/bin/python` (shebang in script)

---

## What existed before this session

The tool already had:
- **Compressed code map** — one line per file: path (with Unicode symbol compression), imports, exports
- **Annotation extraction** — `@PATTERN`, `@CRITICAL`, `@DEPENDS`, `@DOMAIN` from JSDoc blocks
- **Dependency graph** — networkx-based with text/JSON/PNG output, cycle detection, hotspot analysis
- **Filtering** — `--filter-filename`, `--filter-content`, `--regex`
- **Path compression** — `/src/` → `/`, `/components/` → `/¢/`, `/features/` → `/ƒ/`, etc.
- **Parallel processing** — ThreadPoolExecutor with 64 workers

---

## Everything built in this session (chronological)

### Phase 0: Foundation — Symbol Table (`symbol_table.py`)
**What:** Cross-file export/import resolution engine. Parses every file's AST to extract structured exports (name, kind, line, params, return type) and imports (local name, original name, resolved file path). Builds two derived indexes: `export_index[symbol_name]` and `import_consumers[file][symbol]`.

**Why:** Every analysis feature needs to answer "given identifier X in file A, where was it defined?" The symbol table answers this in O(1).

**Key capability:** Resolves imports via `graph_resolver.py` which handles tsconfig paths, `@/` aliases, extension probing, and index.ts fallback.

### Phase 1: Core Analysis Features

#### Feature 1: Content Filter AND Mode
**Flag:** `--content-mode AND|OR`
**What:** OR returns files matching ANY pattern. AND returns files matching ALL patterns.
**Example:** `--filter-content '["useCardStore","getCachedForms"]' --content-mode AND` → 1 file (vs 26 with OR)

#### Feature 2: Dead Export Finder (`dead_exports.py`)
**Flag:** `--dead-exports`, `--dead-exports-ignore PATTERNS`
**What:** Cross-references every export with every import. Reports exports nothing imports.
**Accuracy journey:** Started at 1,382 false-heavy → fixed through 5 rounds:
- Dynamic `import()` detection (next/dynamic, React.lazy, await import) → -74
- Template literal import expansion (`import(\`../${locale}/${page}/content\`)` → glob match) → -81
- Re-export consumer tracking (`export { X } from './source'` now registers as import) → -417
- Destructured multi-symbol (`const { X, Y } = await import()` registers ALL symbols) → -99
- Namespace/wildcard imports (`import * as X` or `export * from` marks all exports consumed) → -40
**Final:** 671 dead exports (51% reduction from initial false positives)
**Smart exclusions:** Next.js framework exports (page.tsx, route.ts, GET/POST/metadata), configurable ignore patterns

#### Feature 3: Impact Analysis (`impact_analysis.py`)
**Flag:** `--impact EXPORT_NAME --from FILE_PATH`
**What:** Finds all call sites of a specific export. Shows the arguments passed, what the caller does with the return value, and which function contains the call.
**Example output:** `createFieldConfig` → 4 consumer files, 7 call sites, each with line number, enclosing function, and code snippet

#### Feature 4: Trace Mode (`trace.py`)
**Flag:** `--trace VARIABLE [--file FILE]`
**What:** Follows a variable through the codebase: where it's exported, imported, called, assigned, and used.
**Key capabilities added during session:**
- **Alias resolution both ways:** tracing `checkQuotaDirect` (an alias) finds the original `checkQuota` export. Tracing `checkQuota` finds the `checkQuotaDirect` alias usage.
- **Local function support:** `--trace "handleSend"` auto-discovers the file containing the local function (not exported) and traces within it, showing LOCAL_DEF, CALLS_INTO, and all references.
- **Serialization boundary detection:** When a traced function contains `JSON.stringify` or `JSON.parse`, marks it with [SERIALIZE]/[DESERIALIZE]. Scans the function's AST body, not just name matching.
- **Template file scanning:** Scans `.md` files for `{{variableName}}` Mustache patterns. Found `builder-assistant.md:8 {{cardJson}}`.
- **Helpful hints:** When trace finds nothing, suggests alternatives based on the variable name pattern (string constants → grep, property names → --data-flow).

#### Feature 5: Call Graph (`call_graph.py`)
**Flag:** `--call-graph FUNCTION --file FILE [--call-depth N]`
**What:** Builds a depth-limited call tree from a function, resolving cross-file calls via the symbol table.
**Key capabilities added during session:**
- **Noise filtering:** JS/TS builtins, React hooks, common library utils (toast, captureException, console.log, Array.map, etc.) filtered out. Only internal project function calls shown.
- **Registry dispatch resolution:** `handlers[command.command](...)` → resolves ALL values in the handlers Record as call targets. This was the hardest fix — required `_resolve_registry_values()` to parse the const object, `_resolve_registry_key_value_map()` to build key→value mapping, and `_resolve_object_property()` to follow member expressions through imports.
- **Barrel file following:** When a function is re-exported through an index.ts barrel, `_follow_reexport_chain()` traces through re-exports to find the actual definition file.
- **Ref indirection:** `someRef.current(args)` → finds `someRef.current = dispatchCommand` assignment and resolves the actual function.
- **useCallback/useMemo support:** `_find_nested_arrow()` finds arrow functions wrapped inside `useCallback()` or `useMemo()` calls, not just direct `const x = () => {}`.
- **Safety limits:** Max 200 total nodes, max 25 children per node.

#### Feature 6: Structural Diff (`diff_structure.py`)
**Flag:** `--diff-structure FILE1 FILE2 [FILE3]`
**What:** AST-level structural comparison using `apted` (tree edit distance). Shows pairwise similarity %, shared patterns, and divergences.
**Bug fixed:** `apted.Tree` constructor takes `*children` not `[children]`.

#### Feature 7: Diff-Aware Mode (`diff_aware.py`)
**Flag:** `--since REV [--no-dependents]`
**What:** Shows only files changed since a git revision + their dependents.
**Bug fixed:** Was comparing against working tree (showed all 1770 files). Fixed to compare `REV..HEAD`.

#### Feature 8: Annotation Queries (`annotation_query.py`)
**Flag:** `--query-annotations TAG [--annotation-value PATTERN]`
**What:** Searchable annotation database. Filters baseplain output to matching files.
**Bug fixed:** Was appending results without filtering baseplain. Now rebuilds baseplain with only matching files, recalculates all header counts.

#### Feature 9: Domain Grouping (`domain_grouping.py`)
**Flag:** `--group-by domain|directory`
**What:** Groups output by `@DOMAIN` annotation or top-level directory.
**Bug fixed:** `@example` (lowercase) wasn't being used as a tag boundary, causing domain values to include example text. Fixed regex to split at any `@[A-Za-z_]+` boundary.

#### Feature 10: Type Flow (`type_flow.py`)
**Flag:** `--type-flow TYPE_NAME`
**What:** Tracks where a type is defined, used as annotations, cast, serialized/deserialized. Detects type safety gaps (unsafe double casts, JSON.parse without assertion).

#### Feature 11: AI Artifacts (`ai_artifacts.py`)
**Flag:** `--ai-artifacts`
**What:** Extracts prompt/system-message files, tool declarations, detects tool overlap.

### Phase 2: Advanced Analysis Features

#### Feature 12: Verify Flow (`verify_flow.py`)
**Flag:** `--verify-flow '["fn1","fn2"]' --from-function FUNC --file FILE`
**What:** Checks whether expected function calls are reachable from an entry point in the call graph. Catches missing wiring.
**Key capability:** Resolves through registry dispatch, barrel re-exports, and ref indirection. If a function exists but isn't reachable, shows where it IS called from and generates actionable hints.
**Text-level fallback:** Added externally (by user/linter) — checks source text when AST call graph misses patterns like ref calls, array iteration, destructured hook returns.

#### Feature 13: Mutation Tracking (`mutations.py`)
**Flag:** `--mutations FUNCTION --file FILE [--mutations-depth N]`
**What:** Analyzes what a function WRITES: DB writes (prisma.create/update/delete), API calls (fetch POST/PUT/DELETE), state mutations (setState, Zustand store methods), cache mutations (revalidatePath/Tag), filesystem operations.
**Bug fixed:** `--mutations-depth` wasn't following local (non-exported) function calls inside loops. Fixed to check `_find_function_node` on the current file before trying cross-file resolution.
**Example:** `runExpiredSubscriptionCleanup` at depth 1 showed 10 DB writes. At depth 2 showed 13 (follows into `processExpiredUser`).

#### Feature 14: Data Flow / Taint Tracking (`data_flow.py`)
**Flag:** `--data-flow VAR --from-function FUNC --file FILE [--data-flow-depth single|cross-file]`
**What:** Tracks how a variable flows through a function: source → transforms → validations → sinks.
**Classifies transforms:** CAST (as Type), SANITIZE (.trim()), VALIDATE (.test(), .includes()), PARSE (JSON.parse, parseInt), DERIVE (computed value).
**Detects sinks:** DB writes (prisma), API calls (fetch POST), state mutations, DOM render (dangerouslySetInnerHTML), serialization (JSON.stringify).
**Function name heuristic:** `sendWebhook`, `saveToDb`, `uploadFile` etc. detected as sinks by name.
**Fire-and-forget detection:** Unwraps `.then()` chains — `sendWebhook(...).then(...)` correctly detected as a sink.
**Cross-file mode:** When data flows into `fetch('/api/foo')`, resolves to `app/api/foo/route.ts` and shows the server handler.
**Warnings:** "Input reaches sink WITHOUT validation", "No length limit check (DoS)", "Data propagates to multiple trust boundaries", "Only type casts — no runtime validation".
**Helpful hints:** When no data flow found, explains possible reasons (property name, DB column, nested callback).

#### Feature 15: Annotation Validation (`validate_annotations.py`)
**Flag:** `--validate-annotations [all|depends|domain|critical|orphaned]`
**What:** Detects annotation drift — stale @DEPENDS, missing declarations, orphaned references, @CRITICAL contradictions.
**5 checks:**
1. Stale @DEPENDS — declared but not imported (325 found)
2. Missing @DEPENDS — imported but not declared (446 found)
3. @DOMAIN validation — checks against known domain list (0 issues — perfect)
4. Orphaned references — @DEPENDS pointing to deleted files (2 after tuning, was 266)
5. @CRITICAL contradictions — code violating declared rules (2 after tuning, was 27)
**Tuning:** Filters npm packages, DB table names, TypeScript types, function names, constants, env vars, CSS files from orphaned check. @CRITICAL now checks function CALL patterns, not bare word presence.

#### Feature 16: Architecture Boundary Enforcement (`boundaries.py`)
**Flag:** `--check-boundaries [--rule NAME]`, `--init-boundaries`
**What:** Validates imports against declared domain boundary rules from `.baseplain/boundaries.yaml`.
**Config format:** YAML with `from: {domains: [...], paths: [...]}` and `cannot_import: {domains: [...], paths: [...]}`.
**Auto-generation:** `--init-boundaries` analyzes current @DOMAIN import patterns, generates rules for every clean boundary.
**Includes simple YAML parser fallback** when PyYAML not installed.

#### Feature 17: AI Pipeline View (`ai_pipeline.py`)
**Flag:** `--ai-pipeline PROMPT_ID` or `--ai-pipeline all`
**What:** Maps the full AI pipeline: prompt config → tool declarations → executor registry → handler functions → side effects.
**Shows:** Model, prompt file, variables, tools-to-executors mapping with side-effect categories (STATE/DB WRITE/API CALL/PASSTHROUGH), unmapped tools, unregistered executors, client entry points.
**Follows imports** in tool index files to resolve shared tool declarations.

#### Feature 18: Security Audit (`security_audit.py`)
**Flag:** `--security-audit [all|api|ai] [--critical-only]`
**What:** Auto-discovers untrusted input entry points, traces data flow to sinks, classifies findings.
**Entry points discovered:** API routes (POST/PUT/DELETE with request.json/formData), AI function call response handlers (functionCalls.args).
**Classification:**
- CRITICAL: untrusted input reaches sink with NO schema validation
- WARNING: validation exists but gaps (no length check, partial schema)
- PASSED: full validation chain source → validate → sink
**Tested:** 187 entry points, 42 critical, 62 warnings, 83 passed. AI-only scope found 3 critical issues (functionCall.args → state without validation).

---

## Output Cleanliness Fix

All focused analysis features (`--impact`, `--trace`, `--call-graph`, `--type-flow`, `--verify-flow`, `--mutations`, `--data-flow`, `--validate-annotations`, `--check-boundaries`, `--ai-pipeline`, `--dead-exports`, `--ai-artifacts`, `--diff-structure`, `--query-annotations`, `--security-audit`) now suppress the full baseplain output and show only their analysis results.

Only `--group-by` includes the baseplain (it reorganizes it with domain headers — that's its purpose).

---

## Dependencies

**Already installed (no action needed):**
| Library | Version | Purpose |
|---------|---------|---------|
| `tree-sitter` | 0.25.2 | AST parsing |
| `tree-sitter-typescript` | 0.23.2 | TS/TSX grammar |
| `networkx` | 3.4.2 | Dependency graph |
| `matplotlib` | - | PNG graph visualization |
| `graphviz` | 0.21 | Graph export |
| `GitPython` | 3.1.44 | Diff-aware mode |
| `apted` | 1.0.3 | Structural diff (tree edit distance) |

---

## File Structure

```
/Users/piotr/Desktop/Baseplain/
  baseplain                    # Main script (~1,550 lines)
  README.md                           # Complete documentation
  .gitignore
  baseplain_lib/
    __init__.py
    symbol_table.py                   # Cross-file symbol resolution (976 lines)
    graph_resolver.py                 # Import path resolution
    graph_builder.py                  # Dependency graph via networkx
    graph_output.py                   # Text/JSON/PNG output
    output_paths.py                   # Deterministic .baseplain/ filenames
    dead_exports.py                   # Unused export detection
    impact_analysis.py                # Export call site analysis
    trace.py                          # Variable flow tracing
    call_graph.py                     # Depth-limited call tree
    diff_structure.py                 # AST structural comparison
    diff_aware.py                     # Git-based changed file detection
    annotation_query.py               # Annotation search engine
    domain_grouping.py                # Output grouping
    ai_artifacts.py                   # AI prompt/tool extraction
    type_flow.py                      # Type tracking
    verify_flow.py                    # Function reachability verification
    mutations.py                      # Side-effect analysis
    data_flow.py                      # Variable taint tracking
    validate_annotations.py           # Annotation drift detection
    boundaries.py                     # Architecture boundary enforcement
    ai_pipeline.py                    # Prompt-to-executor pipeline mapping
    security_audit.py                 # Security audit
```

**Total:** 27 files, ~10,900 lines of Python

---

## Key Technical Decisions

1. **tree-sitter over tsc:** No TypeScript compiler dependency. Pure AST parsing. Faster, no node_modules needed.
2. **Symbol table built on demand:** Only constructed when analysis features are active. Adds ~3s for 1,830 files.
3. **Resolve-first, filter-second:** Call graph resolves every call via symbol table FIRST, only filters unresolved calls as noise. This prevents filtering out project functions that happen to share names with builtins.
4. **Barrel file following:** `_follow_reexport_chain()` traces through `export { X } from './Y'` chains to find actual function definitions. Critical for Next.js codebases that use index.ts barrels.
5. **Registry dispatch resolution:** `handlers[key](args)` → extracts all values from the const Record object and treats each as a call target. Makes verify-flow work through the command dispatcher pattern.
6. **Solo feature output suppression:** When running a focused analysis feature, the full baseplain is suppressed. Only `--group-by` keeps it.

---

## Known Limitations

1. **TypeScript only** — no Python, Go, Rust, etc. support. Would need separate grammar + extraction logic per language.
2. **No type information** — no tsc, no LSP. Can't resolve overloads or generic type parameters.
3. **Ref indirection is heuristic** — `someRef.current(args)` resolved by finding `someRef.current = X` assignment in same file. Won't follow cross-file ref assignments.
4. **String-based dispatch partially resolved** — `handlers[key](args)` works for const Records. `Map.get()` dispatch not yet supported.
5. **Security audit false positive rate** — 42 CRITICAL on bxflow includes some routes where validation exists but in a different code path (e.g., DELETE handler shares a `request.json()` line with POST but has its own validation).
6. **Dead exports: 671 remaining** — some are genuinely dead, some are consumed via patterns not yet tracked (conditional requires, dynamic string-based imports).

---

## Test Codebase

All features tested against:
```
/Users/piotr/Desktop/NextVirtugoV2/bxflow/src
  1,830 files (.ts, .tsx, .jsx)
  ~500K lines of code
  1,822 annotated with @DOMAIN
  21 domains
  235 API route files
  6 AI prompt pipelines
```

---

## Git History (key commits on petertamai/baseplain)

```
82bc3e5 Add security audit (--security-audit)
23f0d91 Update README with all 23 analysis flags
d584b57 Suppress baseplain for all analysis features
bbb4ce3 Fix --mutations-depth: follow local function calls
be761e4 Add --mutations-depth flag and helpful hints
f39c711 Add AI pipeline view (--ai-pipeline)
5ec3f8d Add architecture boundary enforcement (--check-boundaries)
f8cb1d6 Add annotation drift detection (--validate-annotations)
99ce5f9 Add mutation tracking and data flow / taint analysis
56a855a baseplain v2: full static analysis suite
a050ffc Initial commit: baseplain with annotation extraction
```

---

## What the next session should know

1. **Working directory:** `/Users/piotr/Desktop/Baseplain/`
2. **Test command:** `baseplain /Users/piotr/Desktop/NextVirtugoV2/bxflow/src --light --<feature>`
3. **The old repo at GlobalScripts still has `baseplain_lib/` folder** — it's NOT the live version. The live code is in Baseplain.
4. **`verify_flow.py` was modified externally** after the session — added text-level fallback matching for patterns the AST call graph misses (ref calls, array iteration, destructured hook returns).
5. **`boundaries.yaml` at bxflow** was regenerated with full 21-domain ruleset.
6. **The `--security-audit` critical count (42) is higher than expected** — needs tuning to reduce false positives from shared `request.json()` lines across multiple handlers in the same route file.
7. **Every analysis flag suppresses baseplain output** — only `--group-by` keeps it. This was the last fix before handover.
