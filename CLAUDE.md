# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Is

baseplain is a Python CLI static analysis tool for TypeScript/TSX/JavaScript codebases. Built on `tree-sitter-typescript`, it parses every file into an AST, builds a cross-file symbol table, and provides 18+ analysis features on top of it. Works with both ES modules (`import`/`export`) and CommonJS (`require`/`module.exports`).

**Purpose:** Give an LLM or developer the complete structural, contractual, and behavioral picture of a large codebase in seconds. One command replaces 15+ minutes of manual file reading.

**GitHub:** `petertamai/baseplain` (private, branch `main`)

## Validated Against 3 Codebases

| Project | Stack | Files | Result |
|---------|-------|-------|--------|
| BXFlow | TS, Next.js, Prisma, Zod | 1,855 | 14 critical, 122 passed, 587 dead exports |
| Accware.ai | JS CommonJS, Express, Mongoose, Joi | 775 | 31 critical, 96 warnings, 369 passed |
| Firecrawl | TS, Express, Supabase | 371+45 | 0 critical, 6 warnings, 170 passed, 176 entry points |

## Dependencies

```bash
pip install tree-sitter tree-sitter-typescript networkx matplotlib apted gitpython
```

Python interpreter: `/Users/piotr/miniconda3/bin/python` (shebang in main script).

## Running

```bash
# Basic scan (globally accessible via PATH)
baseplain [directory] [options]

# TypeScript project
baseplain ./src --light --security-audit

# JavaScript project (add -e .js)
baseplain ./backend/src -e .js --light --security-audit

# Common analysis commands
baseplain ./src --light --dead-exports
baseplain ./src --light --trace "someExport"
baseplain ./src --light --call-graph "POST" --file "app/api/route.ts" --call-depth 3
baseplain ./src --light --mutations "handler" --file "controllers/auth.ts" --mutations-depth 3
baseplain ./src --light --data-flow "body" --from-function "POST" --file "route.ts" --data-flow-depth cross-file
baseplain ./src --light --verify-flow '["fn1","fn2"]' --from-function "POST" --file "route.ts"
```

There are no tests, no linter, and no build step. Single executable Python script (`baseplain`) with library modules in `baseplain_lib/`.

## Architecture

The main script (`baseplain`, ~1,600 lines) handles CLI parsing, tree-sitter parsing, file scanning, and output formatting. Uses `ThreadPoolExecutor` (default 64 workers) for parallel file processing.

`baseplain_lib/` contains modular analysis passes:

- **Foundation**: `symbol_table.py` builds a cross-file symbol table. Handles ES module `import`/`export` AND CommonJS `require()`/`module.exports`. `graph_resolver.py` resolves TS import paths (tsconfig aliases, `@/` paths, extension probing, index.ts fallback, barrel files).
- **Stack Registry**: `sink_registry.py` loads project-specific stack config from `.baseplain/stack.json`. Built-in presets for 7 ORMs and 5 frameworks. Falls back to Prisma + Next.js defaults.
- **Graph**: `graph_builder.py` (networkx DiGraph), `graph_output.py` (txt/json/png), `output_paths.py` (deterministic `.baseplain/` filenames).
- **Analysis modules**: Each is a self-contained `analyze_X()` + `format_X()` pair. They receive the symbol table and parsed AST data, return structured results.

### Call Graph Resolution Chain

The call graph resolves calls in this priority order:
1. **Imported functions** — via symbol table imports/exports
2. **Same-file exports** — functions exported from the current file
3. **Class static methods** — `ClassName.method()` resolved to class body
4. **Local functions** — non-exported functions in the same file via `_find_function_node`
5. **`new ClassName()`** — constructor calls resolved to class constructor body
6. **Registry dispatch** — `handlers[key](args)` → extracts all values from const Record
7. **Ref indirection** — `someRef.current(args)` → finds assignment

### Verify-Flow Deep Resolution

`verify_flow.py` goes beyond the basic call graph:
1. **Callback argument resolution** — finds call sites of the entry function, reads actual arguments passed, resolves callback functions (imported + local), traces their call graphs
2. **Typed parameter methods** — reads `: TypeName` annotations on parameters, resolves type through imports, finds methods called on the parameter
3. **Text-level fallback** — catches ref calls, array iteration, destructured hook returns

### Mutations Detection

`mutations.py` detects these side-effect categories:
- **DB writes** — Prisma, Supabase, Drizzle, Mongoose, etc. (from sink registry)
- **Cache writes** — Redis operations (`set`, `del`, `sadd`, `hset`, etc.)
- **Queue operations** — BullMQ `add`, `addBulk`
- **State mutations** — `setState`, `dispatch`, `push`, property assignments (`obj.prop = value`, `this.prop = value`)
- **Event emissions** — `this.emit('event')`
- **API calls** — `fetch()` with POST/PUT/DELETE
- **Filesystem** — `fs.writeFile`, etc.
- **Cache invalidation** — `revalidatePath`, `revalidateTag`

Post-validates every reported mutation against the actual source line to prevent fabrications.

### Security Audit Entry Points

Discovers entry points via multiple strategies:
1. **Next.js/SvelteKit** — named export handlers (`POST`, `PUT`, `DELETE`) in route files
2. **Express/Fastify/Hono** — `req.body`/`req.files` in controller/route files
3. **Broad fallback** — any file accessing untrusted input when fewer than 5 entries found
4. **AI response handlers** — `functionCall.args` patterns

Recognizes validation via: Zod/Joi/Yup schemas, destructuring whitelist, `pick()`, middleware chain detection. Mongoose-only DB sinks downgraded to WARNING (schema validation exists but no business logic checks).

### Data Flow

Tracks variables through: transforms (CAST, SANITIZE, VALIDATE, PARSE, DERIVE), validations (guard clauses, conditionals), and sinks (DB WRITE, CACHE WRITE, API CALL, STATE, DOM). Blanks out nested callback bodies to prevent false scope bleeding. Skips `var: undefined` as data removal. Distinguishes type annotations from runtime parameters.

## Stack Config (`.baseplain/stack.json`)

Projects place a `.baseplain/stack.json` in their scan root to configure patterns:

```json
{
  "stack": {
    "framework": "express",
    "orm": "mongoose",
    "validation": "joi"
  },
  "custom_state_methods": ["addItem", "removeItem"],
  "known_domains": ["auth", "billing", "shop"]
}
```

Supported ORMs: `prisma`, `supabase`, `drizzle`, `mongoose`, `typeorm`, `knex`, `kysely`
Supported frameworks: `nextjs`, `express`, `fastify`, `hono`, `sveltekit`
Supported validators: `zod`, `yup`, `joi`, `valibot`, `arktype`

When no config exists, defaults to Prisma + Next.js + Zod. Each project gets its own config auto-loaded from `scan_root/.baseplain/stack.json`.

## Skills

Two Claude Code skills in `~/.claude/commands/`:
- `/baseplain` — how to use the tool, auto-detects scan root + file extensions
- `/baseplain-init` — investigates a new project, generates `.baseplain/stack.json`

Skill definitions also saved in `docs/skill-baseplain.md` and `docs/skill-baseplain-init.md`.

## Docs

| File | Contents |
|------|----------|
| `docs/ToImplement.md` | Original portability analysis — what was hardcoded, what's now configurable |
| `docs/SecurityAuditV3-Plan.md` | Middleware chain + Mongoose downgrade implementation plan |
| `docs/firecrawl-bugfix-plan.md` | 18-bug fix plan with edge case analysis |
| `docs/roadmap-python-support.md` | Python language support roadmap (Phase 1-3) |
| `docs/baseplain-init.md` | Full baseplain-init skill specification |
| `examples/` | Stack config templates for different ORMs/frameworks |

## Important Notes

- The old copy at `/Users/piotr/Desktop/GlobalScripts/baseplain_lib/` is NOT the live version
- `.baseplain/boundaries.yaml` at BXFlow has a full 21-domain ruleset
- CommonJS support: `module.exports`, `exports.X`, `require()` all parsed correctly
- Dead exports skip `.d.ts` ambient declarations and structurally-referenced types
- Call graph follows local function calls, `new ClassName()` constructors, and class static methods
