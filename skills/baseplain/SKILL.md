---
name: baseplain
description: Use when investigating, tracing, understanding, or mapping a TypeScript/JavaScript/TSX codebase — finding where a symbol or class method is used, what breaks if you change an export, building a call graph, tracking what a function mutates, auditing security/data-flow, or getting the whole codebase structure in one compressed map instead of reading many files. Run this BEFORE grepping or reading files one-by-one. Requires the `baseplain` CLI (`pip install baseplain`).
---

> **Prerequisite:** this skill drives the `baseplain` CLI. If `baseplain` is not found, install it once: `pip install baseplain` (works on macOS, Linux, Windows; pulls all dependencies automatically).


## NON-NEGOTIABLE: Use baseplain FIRST. Always.

**STOP. Before you run Grep, before you run Read on 5 files, before you manually search - run baseplain.** It gives you 10x more information in one command than manual searching ever will. Every line number it returns is exact. Every trace is complete.

**When the user asks you to investigate, analyse, understand, trace, or find anything in the codebase, your FIRST action is a baseplain command.** Not grep. Not reading files one by one. Not guessing at file paths. baseplain.

## Step 0: Determine the right command prefix

**BEFORE running any baseplain command**, determine two things:

### 1. Scan root (where the source code lives)

Do NOT assume `./src`. Check:
```bash
ls -d src/ app/ backend/src/ lib/ 2>/dev/null
```

| Found | Scan root |
|-------|-----------|
| `src/` exists | `./src` |
| `backend/src/` exists | `./backend/src` |
| `app/` exists, no `src/` | `./app` |
| None of the above | `.` (project root) |

### 2. File extension flag

Check what language the project uses:
```bash
ls src/*.ts src/**/*.ts 2>/dev/null | head -1  # TypeScript?
ls src/*.js src/**/*.js 2>/dev/null | head -1  # JavaScript?
```

| Project type | Flag |
|-------------|------|
| TypeScript (.ts/.tsx) | No flag needed (default) |
| JavaScript (.js) | `-e .js` or `-e .js .jsx` |
| Mixed | `-e .ts .tsx .jsx .js` |

### 3. Your command prefix

Combine scan root + extension flag. Use this for ALL commands:

```
baseplain <SCAN_ROOT> <EXT_FLAG> --light
```

Examples:
- TypeScript Next.js: `baseplain ./src --light`
- JS Express backend: `baseplain ./backend/src -e .js --light`
- Mixed monorepo: `baseplain ./packages/api/src -e .ts .tsx .js --light`

### 4. Stack config check

If `.baseplain/stack.json` exists in the scan root, baseplain loads it automatically. If not, and the project is NOT Next.js + Prisma + Zod, run `/baseplain-init` first to generate it.

---

## Match the user's request to the right feature

| User says... | You run... | NOT this |
|-------------|-----------|----------|
| "Find where X is used" | `--trace "X"` | ~~grep -rn "X"~~ |
| "What happens if I change X" | `--impact "X" --from "file"` | ~~reading every file that imports X~~ |
| "How does this API work" | `--call-graph "POST" --file "route.ts"` | ~~reading the route file top to bottom~~ |
| "What does this component render?" | `--call-graph "MyComponent" --file "..."` | ~~reading the JSX return manually~~ |
| "Who renders this component / what pages use it?" | `--call-graph "Foo" --file "..." --graph-direction in` | ~~3× --trace + manual stitching~~ |
| "What does this function do" | `--mutations "func" --file "file"` | ~~reading the function and guessing~~ |
| "Is this input validated" | `--data-flow "var" --from-function "func"` | ~~manually tracing variable assignments~~ |
| "Did my refactor break anything" | `--verify-flow '["fn1","fn2"]'` | ~~running tsc and hoping~~ |
| "Are these calls still parallel?" | `--verify-parallel '["fn1","fn2"]'` | ~~reading the code and guessing~~ |
| "Show me the full AI pipeline" | `--ai-pipeline "builder-assistant"` | ~~tracing prompt→tools→executors manually~~ |
| "Find files about auth" | `--filter-filename '["auth"]'` | ~~find . -name "*auth*"~~ |
| "Are boundaries clean" | `--check-boundaries` | ~~reading imports manually~~ |
| "Is my code secure?" | `--security-audit` | ~~manually reviewing every API route~~ |
| "What stack does this project use?" | `--stack-discover` | ~~reading package.json manually~~ |
| "Set up stack.json for this project" | `--stack-discover --write` | ~~writing stack.json by hand~~ |
| "What cache/queue clients does this use?" | `--mutations-discover` | ~~grepping for Redis imports~~ |
| "What validators/auth guards does this have?" | `--security-discover` | ~~grepping for schema names~~ |

### The decision process for EVERY investigation:

1. **Determine your command prefix** (scan root + extensions). Do this ONCE per session.
2. **What is the user actually asking?** Map it to a feature from the table above.
3. **Run baseplain with the matching feature.** One command.
4. **Read the output.** It has exact line numbers, file paths, and categorised results.
5. **Only THEN use Read/Grep** for the specific lines baseplain identified - not for discovery.

**If you catch yourself running Grep to find a function, STOP.** Use `--trace`. If you catch yourself reading 5 files to understand a flow, STOP. Use `--call-graph`. If you're about to edit a function without checking consumers, STOP. Use `--impact`.

---

## The 90% tools (use these daily)
- **`--impact`** — **Run BEFORE editing any exported function, hook, or utility. Non-negotiable.** Shows every call site with actual arguments.
- **`--verify-flow`** — **Run AFTER implementing a plan. Non-negotiable.** Verifies every planned step is reachable from the entry point.
- **`--mutations`** — **Run to understand blast radius.** Shows what a function WRITES: DB writes, state mutations, external API calls, read-only calls.
- **`--data-flow`** — **Run for single-variable security review.** Tracks untrusted input from source through transforms/validations to sinks.
- **`--security-audit`** — **Run for full codebase security scan.** Finds CRITICAL/WARNING issues across all entry points.
- **`--trace`** — your go-to for "where is this thing and who uses it"
- **`--call-graph`** — understand complex functions before modifying them
- **`--filter-filename` / `--filter-content`** — fast file discovery

### The 10% tools (use situationally)
- **Graph** (drop `--light`) — architecture overview, cycle detection, hotspot discovery
- **`--type-flow`** — when debugging type mismatches or unsafe casts
- **`--diff-structure`** — when comparing similar files for refactoring
- **`--ai-artifacts`** — when working on AI prompts or tool declarations
- **`--dead-exports`** — periodic cleanup

---

## Quick Reference

**Replace `CMD` below with your project's command prefix.**

### Find Files
```bash
# By filename pattern
CMD --filter-filename '["auth","session"]'

# By content (files containing ALL terms)
CMD --filter-content '["useCardStore","getCachedForms"]' --content-mode AND

# Regex patterns
CMD --filter-filename '["route\\.ts$"]' --regex
```

### Trace — Follow a symbol through the codebase
```bash
CMD --trace "useCardStore"
CMD --trace "protect"           # works for CommonJS exports too
CMD --trace "handleSend"        # auto-discovers local (non-exported) functions
```

### Impact Analysis — MANDATORY before changing any export
```bash
CMD --impact "createFieldConfig" --from "features/builder/lib/field-registry.ts"
```

Consumers are found through **barrel re-export chains**: a component importing the symbol via `@/lib/index` (which re-exports from `./utils`) is correctly listed with its real call site. tsconfig path aliases resolve from the **nearest** `tsconfig.json` at or above the scan root, so projects scanned at their root (no `src/` wrapper) resolve identically to `./src` layouts.

### Call Graph — Execution tree from an entry point
```bash
CMD --call-graph "POST" --file "app/api/ai/scan-website/route.ts" --call-depth 3
CMD --call-graph "processIncomingMessage" --file "services/bot.service.js" --call-depth 3
CMD --call-graph "BuilderChatDrawer" --file "features/builder/components/BuilderChatDrawer.tsx" --call-depth 2
```

**Resolution coverage:** besides imports, same-file exports, class statics, local functions, `new ClassName()`, registry dispatch and ref indirection, the call graph also resolves: `this.method()` to the enclosing class's method, callbacks inside `.then()/.catch()/.finally()` chains (inline arrows and function references), and `ns.foo()` calls through `export * as ns from './x'` namespace re-exports.

**JSX-aware (React/TSX projects):** `--call-graph` resolves `<Foo />` inside a component as an outbound call edge to `Foo`. JSX children appear at the bottom of the tree annotated `[jsx]`, with a `↳` line showing the props passed at that call site:

```
├── ChatHeader()  lib/ai-chat/index.ts:26  [jsx]
│   ↳ credits={credits}  hasMessages={messages.length > 0}  onClear={handleClear}
├── ChatMessages()  lib/ai-chat/index.ts:63  [jsx]
│   ↳ messages={messages}  onSuggestedAction={handleSuggestedAction}
```

JSX edges resolve through barrel re-exports and recurse normally — if `ChatMessages` itself renders other internal components, those appear as its children too. External library components (`<Button />`, `<div>`) are silently filtered.

**Inbound direction — who renders this component?**

Add `--graph-direction in` to walk the tree upward instead of downward:

```bash
CMD --call-graph "ChatHeader" --file "lib/ai-chat/components/ChatHeader.tsx" --graph-direction in --call-depth 5
```

Output shows every component that renders `<ChatHeader />`, their parents, up to the page roots — with the props passed at each render site:

```
INBOUND JSX TREE: ChatHeader
  ← BuilderChatDrawer()  features/.../BuilderChatDrawer.tsx:742
      ↳ credits={credits}  hasMessages={messages.length > 0}  onClear={handleClear}
      ← BuilderChatTrigger()  features/.../BuilderChatTrigger.tsx:67
          ↳ (no props)
          ← CardEditorLayout()  features/.../CardEditorLayout.tsx:817
              ↳ (no props)
              ├── ← BuilderContent()       app/.../builder/page.tsx:82
              ├── ← CardEditorContent()    app/.../builder/[id]/page.tsx:263
              ├── ← DashboardBuilderContent()  ...
              └── ← MemberBuilderContent()    ...
```

Use cases:
- **Before changing a component's props** — see every page that ultimately renders it in one command
- **Debugging render discrepancies** — the `↳` props line shows exactly what each page passes differently
- **Dead component detection** — if inbound tree returns 0 render sites, the component is never rendered (more accurate than `--dead-exports` for JSX-only components)

**Registry-loaded components:** Components loaded via `registerField({ definition: { type: 'X' }, loadRender: () => import('...') })` are detected automatically. Their render sites appear tagged `[jsx-registry]` with the registered type string:

```
INBOUND JSX TREE: GoogleReviewsRender
  ← FieldRenderer()  features/.../FieldRenderer.tsx:45  [jsx-registry]
      ↳ via field registry  (type="google_reviews")
      ← BuilderCanvas()  ...
```

### Mutation Analysis — What does this function WRITE?
```bash
CMD --mutations "setupGoogleReviews" --file "features/builder/.../google-reviews.ts"
CMD --mutations "createTransaction" --file "controllers/transaction.controller.js" --mutations-depth 3
```

### Data Flow / Taint Tracking
```bash
CMD --data-flow "url" --from-function "setupGoogleReviews" --file "executors/google-reviews.ts"
CMD --data-flow "content" --from-function "processIncomingMessage" --file "services/bot.service.js" --data-flow-depth cross-file
```

### Security Audit
```bash
CMD --security-audit                    # full scan
CMD --security-audit "api"              # API routes only
CMD --security-audit --critical-only    # only critical findings
```

Security audit recognizes per-project stack from `.baseplain/stack.json`:
- **Prisma/Supabase/Drizzle/Mongoose** — DB write sink detection
- **Next.js/Express/Fastify/Hono** — entry point discovery patterns
- **Zod/Joi/Yup** — validation pattern recognition
- **Mongoose** — downgraded to WARNING when schema validation is the only protection

### Verify Flow — MANDATORY after implementing a plan
```bash
CMD --verify-flow '["guardAiRouteQuotas","releaseAiRouteQuotas"]' --from-function "POST" --file "app/api/ai/scan-website/route.ts"
```

### Verify Parallel — structural proof of concurrency
```bash
CMD --verify-parallel '["getCardStats","getFormStats","getQuotaInfo"]' \
  --from-function "getDashboardNewData" \
  --file "lib/dashboard/queries.ts"
```

Checks that each named function is called **inside `Promise.all`** (parallel), not as a standalone `await` (sequential). Reports which concurrency wave each belongs to. Catches regressions where a parallel refactor silently reverts to sequential — `--verify-flow` would pass either way; `--verify-parallel` only passes when the calls are structurally concurrent.

```
  Wave 0  Promise.all([
    ✓  getCardStats()  line 12
    ✓  getFormStats()  line 13
  ])

  Sequential — standalone await  (NOT parallel):
    ✗  getQuotaInfo()  line 18

  ✗ FAIL — 1 sequential  (2/3 parallel)
```

### Dead Exports
```bash
CMD --dead-exports
CMD --dead-exports --dead-exports-ignore "_prototypes,__tests__"
```

### Domain Queries
```bash
CMD --group-by domain
CMD --query-annotations CRITICAL
CMD --query-annotations DOMAIN --annotation-value "billing"
```

### Architecture Boundaries
```bash
CMD --init-boundaries      # generate .baseplain/boundaries.yaml
CMD --check-boundaries     # validate imports against rules
```

### Diff-Aware — Scope to recent changes
```bash
CMD --since HEAD~5
CMD --since main --no-dependents
```

### Dependency Graph (drop --light)
```bash
baseplain <SCAN_ROOT> <EXT_FLAG> --filter-filename '["auth"]' --graph-depth 2
baseplain <SCAN_ROOT> <EXT_FLAG> --filter-filename '["auth"]' --graph-direction in  # what depends on auth
```

---

## Project Intelligence — Discovery Tools

Three mechanical scan commands that auto-populate `.baseplain/` configs. Run these instead of reading `package.json` or grepping manually.

### Stack detection (run first on any new project)
```bash
CMD --light --stack-discover           # detect + display
CMD --light --stack-discover --write   # detect + write .baseplain/stack.json immediately
```
Reports: framework (with router variant), ORM, validation, 70+ ecosystem packages (auth, email, queue, cache, payments, AI, observability, state, testing...). Also generates ready-to-paste additions for `security.yaml` and `tenant.yaml`.

The `ecosystem` section written to `stack.json` automatically enriches ALL analysis tools:
- `--security-audit` gains trusted sources + auth guards for your auth provider
- `--tenant-isolation` gains exempt routes for Stripe/Paddle webhook endpoints
- `--mutations` gains queue write methods for Inngest/QStash/pg-boss etc.

### Cache/queue/state client discovery
```bash
CMD --light --mutations-discover
```
Finds: Redis/Upstash/ioredis client variables under non-standard names, DB client aliases (wrapped PrismaClient), queue instances with names that don't contain "queue", Zustand store actions, Redux slice reducers. Outputs JSON to merge into `stack.json`.

### Security pattern discovery
```bash
CMD --light --security-discover
```
Finds: local auth guard functions (`requireAuth`, `verifySession`…), project-specific schema validators, logger/telemetry instances (safe sinks), session-derived variable patterns (trusted sources). Outputs YAML to merge into `security.yaml`.

**For a full project setup, use `/baseplain-init`** — it runs all discovery tools in the right order and writes all three config files.

---

## Stack Configuration

baseplain loads `.baseplain/stack.json` from the scan root automatically. This tells it which ORM, framework, and validation patterns to use.

**If no config exists, defaults to Prisma + Next.js + Zod.**

**Fastest way to set it up:** `CMD --light --stack-discover --write`

For manual creation:
```json
{"stack": {"framework": "express", "orm": "mongoose", "validation": "joi"}}
```

Supported: prisma, supabase, drizzle, mongoose, typeorm, knex, kysely | nextjs, express, fastify, hono, sveltekit | zod, yup, joi, valibot, arktype

---

## Output System (truncation-proof)

Every analysis run does three things:

1. **Writes the FULL untruncated report to `<scan_root>/.baseplain/reports/<feature>-<symbol>.txt`** (deterministic name, overwritten per run). The path is printed at the end of every run: `📄 Full report: <path>`.
2. **Prints a bounded digest to stdout** (default 300 lines). If trimmed, the last line is an explicit marker: `… [N more lines omitted — full report: <path>]`. **When you see that marker, Read the report file** — never re-run the command, never reach for head/tail.
3. **Verdict-first layout**: every report carries its RESULT/verdict in the first lines after the section header. Even if output gets cut by anything downstream, the answer survives.

Knobs: `--full` (no trimming), `--stdout-budget N` (custom line budget), `-o FILE` (write everything to FILE, never trimmed).

### Structured output: `--json`

Add `--json` to ANY analysis command for machine-readable results instead of formatted text:

```json
{"schema_version": 1, "scan_root": "...", "stats": {...},
 "findings": {"critical": 1, "warning": 0},
 "features": {"security_audit": {...}, "trace": {...}, "mutations": {...}}}
```

All 22 features populate `features.<name>` with their raw result dicts. **Combine multiple features in one `--json` run to amortize the parse** — one invocation, one parse, many answers. JSON is never trimmed.

### Exit codes & CI gating: `--fail-on`

| Code | Meaning |
|------|---------|
| `0` | Success (default — findings do NOT change the exit code unless `--fail-on` is set) |
| `1` | Findings at/above threshold with `--fail-on critical` or `--fail-on warning` (counted: security-audit + tenant-isolation criticals/warnings, boundary violations, dead exports as warnings) |
| `2` | Usage error — bad/conflicting flags, missing partner flag (`--call-graph` without `--file`), bad paths, malformed JSON args. **Reported instantly, before any parsing** — a typo costs 0.5 s, not 8 s. Also tool errors (add `--debug` for a traceback). |

CI gate example: `CMD --light --security-audit --fail-on critical`

Flag dependencies are strictly validated — there are NO silently-ignored flags. If you pass `--critical-only` without `--security-audit`, `--regex` without a filter, `--rule` without `--check-boundaries`, etc., you get an instant exit-2 error naming the missing partner.

---

## All Flags Reference

| Flag | Description |
|------|-------------|
| `--light` | No graph, compact header (fastest) |
| `-e .js .jsx` | Include JavaScript files (default: .ts .tsx .jsx only) |
| `--filter-filename '["pat"]'` | Filter by filename/path |
| `--filter-content '["pat"]'` | Filter by file content |
| `--content-mode AND` | Require ALL content patterns |
| `--regex` | Treat patterns as regex |
| `--trace VAR` | Trace variable through codebase |
| `--impact NAME --from FILE` | Impact analysis for an export |
| `--call-graph FUNC --file FILE` | Call tree (use `--call-depth N`) |
| `--dead-exports` | Find unused exports |
| `--type-flow TYPE` | Track a type through codebase |
| `--mutations FUNC --file FILE` | What does this function WRITE |
| `--mutations-depth N` | Levels of calls to follow (default 2) |
| `--data-flow VAR --from-function FUNC --file FILE` | Taint tracking |
| `--data-flow-depth cross-file` | Follow into API routes |
| `--verify-flow '["fn1"]' --from-function FUNC --file FILE` | Reachability check |
| `--verify-parallel '["fn1"]' --from-function FUNC --file FILE` | Structural concurrency check — confirms calls are inside Promise.all |
| `--security-audit [all\|api\|ai]` | Security scan |
| `--critical-only` | Only CRITICAL findings |
| `--stack-discover` | Detect framework/ORM/ecosystem from package.json + config files |
| `--stack-discover --write` | Same, plus write `.baseplain/stack.json` immediately |
| `--mutations-discover` | Find Redis/queue/cache client aliases + Zustand/Redux actions |
| `--security-discover` | Find auth guards, validators, safe sinks, trusted sources |
| `--tenant-discover` | Find unregistered local auth wrappers + system routes |
| `--validate-annotations [all\|depends\|domain\|critical]` | Annotation drift |
| `--check-boundaries` | Architecture boundary rules |
| `--init-boundaries` | Generate boundaries.yaml |
| `--ai-pipeline PROMPT_ID` | AI pipeline mapping |
| `--ai-artifacts` | Extract AI prompts/tools |
| `--query-annotations TAG` | Search annotations |
| `--group-by domain\|directory` | Group output |
| `--since REV` | Git diff-aware mode |
| `--diff-structure F1 F2` | AST structural comparison |
| `-o FILE` | Save to file (never trimmed) |
| `--json` | Structured JSON results (schema v1) for all features — never trimmed |
| `--fail-on critical\|warning\|never` | Exit 1 when findings at/above level exist (CI gating) |
| `--full` | Disable the stdout digest budget |
| `--stdout-budget N` | Lines printed before explicit trim marker (default 300; full report always on disk) |
| `--debug` | Full tracebacks on tool errors |

## Rules

### HARD RULES
- **NEVER use Grep/Read for discovery when baseplain can answer.**
- **MANDATORY: Run `--impact` before editing ANY exported function.**
- **MANDATORY: Run `--verify-flow` after implementing ANY multi-step plan.**
- **NEVER pipe baseplain output through `head` or `tail` — and you never need to.** stdout is a bounded, verdict-first digest; the FULL report is always on disk at `.baseplain/reports/` (path printed at the end of every run). If the digest shows an omission marker, Read the report file.
- **ALWAYS determine scan root + extensions BEFORE first command.**

### RECOMMENDED
- **Use `--light`** unless you specifically need the dependency graph.
- **Run `--mutations` before modifying any function with side effects.**
- **Run `--security-audit` before any security review or deploy.**
- **Every line number baseplain returns is exact** — no need to double-check.
