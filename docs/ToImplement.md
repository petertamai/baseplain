# Portability: Making baseplain Stack-Agnostic

## Reality Check: What's Actually Hardcoded

After reading every line of every file in the project, here's the honest audit. The claim "just add a sink registry and it works anywhere" is **partially true but significantly underestimates the work**.

---

## Tier 1: Already Stack-Agnostic (0 work needed)

These features have ZERO framework-specific code. They work on any TypeScript/TSX codebase today:

| Feature | File | Why it's clean |
|---------|------|---------------|
| Codemap generation | `baseplain` main | Pure AST: imports, exports, functions, types |
| Symbol table | `symbol_table.py` | Pure AST: extracts exports/imports, resolves paths |
| Import resolution | `graph_resolver.py` | tsconfig.json + relative paths (universal TS) |
| Dead exports | `dead_exports.py` | Cross-references export_index vs import_consumers |
| Impact analysis | `impact_analysis.py` | Finds call sites via symbol table + AST references |
| Trace mode | `trace.py` | Follows variable through export/import/reference chain |
| Type flow | `type_flow.py` | Regex on `as Type`, `: Type`, `JSON.stringify` |
| Structural diff | `diff_structure.py` | tree-edit-distance on ASTs |
| Diff-aware mode | `diff_aware.py` | git diff + symbol table dependents |
| Dependency graph | `graph_builder.py` + `graph_output.py` | networkx on import edges |
| Annotation queries | `annotation_query.py` | Searches `@TAG` values |
| Domain grouping | `domain_grouping.py` | Groups by `@DOMAIN` or directory |
| Boundary enforcement | `boundaries.py` | Checks imports against YAML rules |
| Annotation validation | `validate_annotations.py` | * see note below |

**Note on `validate_annotations.py`**: Has hardcoded `KNOWN_DOMAINS` (line 34-39: `builder`, `billing`, `auth`, etc.) and `SKIP_IMPORT_PATTERNS` (line 16-22: `@heroui`, `sonner`, etc.) and `_NPM_PACKAGES` (line 312-319). These are BXFlow-specific. **Fix**: move to a `.baseplain/config.yaml` or auto-discover from codebase.

---

## Tier 2: Partially Hardcoded (Configurable Sink Registry Would Fix)

### `security_audit.py` - 5 hardcoded areas

**1. Entry point discovery (lines 122-172)**
```python
# Hardcoded: Next.js route handler pattern
is_route = 'route.ts' in rel or 'route.tsx' in rel
for handler in ('POST', 'PUT', 'DELETE', 'PATCH'):
    if f'function {handler}' in content or f'{handler} =' in content:
```
This ONLY finds Next.js App Router handlers. Misses:
- Express: `app.post('/api/foo', (req, res) => {})`
- Fastify: `fastify.post('/api/foo', async (request, reply) => {})`
- Hono: `app.post('/api/foo', async (c) => {})`
- tRPC: `publicProcedure.mutation(async ({ input }) => {})`
- Next.js Pages Router: `export default function handler(req, res) {}`

**2. Input extraction patterns (lines 129-149)**
```python
if 'request.json()' in line or 'req.json()' in line:  # Next.js App Router only
if 'request.formData()' in line:                        # Next.js App Router only
```
Misses:
- Express: `req.body` (already parsed by middleware)
- Fastify: `request.body`
- Hono: `c.req.json()`, `c.req.parseBody()`
- tRPC: `input` parameter (validated by schema at definition time)

**3. Sink detection (lines 295-367)**
```python
# Hardcoded Prisma patterns
if 'prisma.' in stripped:
    for method in ('create(', 'update(', 'delete(', ...):
```
Only detects Prisma. Misses:
- Supabase: `supabase.from('table').insert()`, `.update()`, `.delete()`
- Drizzle: `db.insert(users).values(...)`, `db.update(users).set(...)`
- Mongoose: `Model.create()`, `doc.save()`, `Model.findOneAndUpdate()`
- TypeORM: `repository.save()`, `repository.delete()`
- Knex/raw SQL: `db.raw('INSERT INTO...')`, `db('table').insert()`
- Kysely: `db.insertInto('table').values(...)`

**4. State mutation patterns (lines 346-355)**
```python
for method in ('addField(', 'removeField(', 'updateField(',
                'setState(', 'dispatch(', '.push('):
```
`addField`/`removeField`/`updateField` are BXFlow Zustand store methods. Generic state mutations (`setState`, `dispatch`, `.push`) are fine.

**5. AI response handler detection (lines 153-172)**
```python
if '.args' in line and ('functionCall' in content or 'fc.' in line):
```
Hardcoded to Gemini function call response shape. Misses:
- OpenAI: `tool_calls[0].function.arguments`
- Anthropic: `content[0].input` (tool_use blocks)
- Vercel AI SDK: `toolInvocations[0].args`

### `mutations.py` - 4 hardcoded areas

**1. Prisma method sets (lines 20-33)**
```python
PRISMA_WRITE_METHODS = frozenset({
    'create', 'createMany', 'update', 'updateMany', 'delete', 'deleteMany', ...
})
PRISMA_READ_METHODS = frozenset({
    'findUnique', 'findFirst', 'findMany', 'count', 'aggregate', ...
})
```

**2. Prisma chain detection (lines 339-358)**
```python
def _is_prisma_chain(parts: list) -> bool:
    return ('prisma' in parts or
            (len(parts) >= 3 and parts[0] in ('tx', 'transaction')))
```

**3. Next.js-specific cache mutations (lines 39-41)**
```python
NEXTJS_CACHE_MUTATIONS = frozenset({'revalidatePath', 'revalidateTag'})
```

**4. BXFlow-specific state mutations (lines 49-57)**
```python
STATE_MUTATION_HINTS = frozenset({
    'addField', 'removeField', 'updateField', 'updateFieldData',
    'reorderFields', 'setFields', 'setCard', 'setTheme',
    'setLoadingStatus', 'setIsLoading', ...
})
```

### `data_flow.py` - 3 hardcoded areas

**1. Same Prisma write methods (lines 47-50)** - duplicated from mutations.py

**2. Prisma sink detection (lines 374-386)**
```python
if 'prisma' in parts or (len(parts) >= 3 and method in PRISMA_WRITE_METHODS):
```

**3. BXFlow state methods (lines 396-403)**
```python
elif method in ('addField', 'removeField', 'updateField', 'updateFieldData',
                 'dispatch', 'setState', 'push'):
```

### `call_graph.py` - 1 hardcoded area

**Next.js noise filter (lines 89-95)**
```python
_NEXTJS_NOISE = frozenset({
    'notFound', 'redirect', 'permanentRedirect', 'revalidatePath', ...
})
```
Not wrong to have this, but it should be configurable so non-Next.js projects don't silently eat calls to functions named `redirect` in their own code.

### `ai_pipeline.py` - Deeply Gemini-specific

**Entire file assumes Gemini architecture (lines 127-147)**:
```python
def _find_prompt_registry(scan_root):
    candidates = [
        scan_root / 'integrations/google-gemini/prompts/registry.ts',
        scan_root / 'lib/ai/prompts/registry.ts',
    ]
```
And the registry parser (lines 149-200) parses BXFlow's exact format: `'prompt-id': { model: '...', promptFile: '...', tools: VAR }`.

This is the most stack-specific module. It would need a complete rewrite or a pluggable adapter to support OpenAI function calling, Anthropic tool_use, Vercel AI SDK, or LangChain.

### `ai_artifacts.py` - Minor issue

Tool declaration detection (line 119) looks for `name: "toolName"` which is the Gemini function calling shape. OpenAI uses the same format, but Anthropic's tool format has `name` at a different nesting level. This works "well enough" as a heuristic.

---

## Tier 3: Framework Assumptions Baked Into Architecture

### `dead_exports.py` - Next.js entry point knowledge (lines 18-43)

```python
DEFAULT_ENTRY_PATTERNS = {
    'page.tsx', 'page.ts', 'layout.tsx', 'route.tsx', 'middleware.ts', ...
}
FRAMEWORK_EXPORT_NAMES = {
    'default', 'metadata', 'generateMetadata', 'GET', 'POST', ...
}
```

These are correct for Next.js and essential for accuracy. For other frameworks:
- Nuxt: `pages/*.vue`, `server/api/*.ts` with `defineEventHandler`
- SvelteKit: `+page.svelte`, `+server.ts` with `GET`/`POST`
- Remix: `routes/*.tsx` with `loader`/`action`
- Astro: `pages/*.astro`

### Main script path compression (lines 75-86)

```python
self.symbol_map = {
    '/src/': '/',  '/components/': '/c/', '/lib/': '/l/',
    '/features/': '/f/', '/app/': '/a/', '/api/': '/b/', ...
}
```

Assumes Next.js directory conventions. A Nuxt project has `/pages/`, `/composables/`, `/server/`; an Angular project has `/modules/`, `/shared/`, `/core/`.

---

## Implementation Plan

### Phase 1: Sink Registry Config File (HIGH IMPACT, MEDIUM EFFORT)

Create `.baseplain/sinks.yaml` that externalizes all hardcoded patterns:

```yaml
# .baseplain/sinks.yaml

# Database write patterns
# Format: "object_pattern.method" where * is wildcard
db_write:
  - pattern: "prisma.*.create"
  - pattern: "prisma.*.update"
  - pattern: "prisma.*.delete"
  - pattern: "prisma.*.upsert"
  - pattern: "prisma.*.createMany"
  - pattern: "prisma.*.updateMany"
  - pattern: "prisma.*.deleteMany"
  - pattern: "prisma.*.$executeRaw"
  - pattern: "prisma.*.$transaction"
  # Supabase
  - pattern: "supabase.from(*).insert"
  - pattern: "supabase.from(*).update"
  - pattern: "supabase.from(*).delete"
  - pattern: "supabase.from(*).upsert"
  # Drizzle
  - pattern: "db.insert"
  - pattern: "db.update"
  - pattern: "db.delete"
  # Mongoose
  - pattern: "*.save"
    context: "mongoose_model"  # only when receiver is a Model instance
  - pattern: "*.create"
    context: "mongoose_model"

# Database read patterns (excluded from mutation tracking)
db_read:
  - pattern: "prisma.*.findUnique"
  - pattern: "prisma.*.findFirst"
  - pattern: "prisma.*.findMany"
  - pattern: "prisma.*.count"
  - pattern: "prisma.*.aggregate"
  - pattern: "supabase.from(*).select"

# External API calls
external:
  - pattern: "fetch(*)"
    method_filter: ["POST", "PUT", "DELETE", "PATCH"]
  - pattern: "axios.post"
  - pattern: "axios.put"
  - pattern: "axios.delete"
  - pattern: "supabase.storage.*"

# State mutations
state:
  - pattern: "setState"
  - pattern: "dispatch"
  - pattern: "*.set"
    context: "zustand"  # requires heuristic
  # Generic: any setX() where X is PascalCase
  - pattern: "set[A-Z]*"
    type: "regex"

# Cache mutations
cache:
  - pattern: "revalidatePath"
  - pattern: "revalidateTag"
  # SWR
  - pattern: "mutate"
    context: "swr"

# Filesystem
filesystem:
  - pattern: "fs.writeFile"
  - pattern: "fs.writeFileSync"
  - pattern: "fs.unlink"
  - pattern: "fs.rm"

# Validation patterns (for security audit)
validation:
  - pattern: "safeParse("
  - pattern: ".parse("
  - pattern: "z.object("
  - pattern: "z.string("
  - pattern: "Schema.parse"
  # Yup
  - pattern: ".validate("
  - pattern: "yup.object("
  # Joi
  - pattern: "Joi.object("
  - pattern: ".validateAsync("
  # Valibot
  - pattern: "parse(schema"
  - pattern: "safeParse(schema"
```

**Files to modify:**
- `mutations.py`: Replace `PRISMA_WRITE_METHODS`, `PRISMA_READ_METHODS`, `STATE_MUTATION_HINTS`, `NEXTJS_CACHE_MUTATIONS`, `_is_prisma_chain()`, `_extract_prisma_model()` with pattern matching against loaded config
- `data_flow.py`: Replace duplicate `PRISMA_WRITE_METHODS`, hardcoded prisma sink detection, state method list
- `security_audit.py`: Replace `_find_sinks()` hardcoded patterns, `VALIDATION_PATTERNS`
- New file: `baseplain_lib/sink_registry.py` — loads `.baseplain/sinks.yaml`, compiles patterns to matchers, provides `classify_call(parts, method) -> category|None`

**Pattern matching engine needed:**
```python
# sink_registry.py sketch

class SinkRegistry:
    def __init__(self, config_path: Path):
        self.rules = self._load(config_path)
        self._compiled = self._compile(self.rules)

    def classify(self, member_parts: list, method: str) -> Optional[str]:
        """Given ['prisma', 'user', 'create'], return 'db_write' or None."""
        full = '.'.join(member_parts)
        for category, patterns in self._compiled.items():
            for pattern in patterns:
                if pattern.matches(full):
                    return category
        return None

    def is_validation(self, line_text: str) -> bool:
        """Check if a line contains a validation pattern."""
        ...
```

**Estimated touch points:** 4 files modified, 1 new file. The rest of the codebase unchanged.

### Phase 2: Entry Point Discovery Adapters (MEDIUM IMPACT, MEDIUM EFFORT)

Create `.baseplain/framework.yaml`:

```yaml
# .baseplain/framework.yaml

framework: nextjs-app-router  # or: express, fastify, hono, sveltekit, nuxt

entry_points:
  # How to find API route handlers
  route_file_pattern: "route.ts"  # or "*.controller.ts" for NestJS
  handler_detection:
    - type: "named_export"
      names: ["GET", "POST", "PUT", "DELETE", "PATCH"]
    # Express alternative:
    # - type: "method_call"
    #   object: "app|router"
    #   methods: ["get", "post", "put", "delete"]

  # How untrusted input enters
  input_patterns:
    - pattern: "request.json()"
      variable: "body"
      type: "api_body"
    - pattern: "request.formData()"
      variable: "formData"
      type: "form_data"
    # Express:
    # - pattern: "req.body"
    #   variable: "body"
    #   type: "api_body"

  # Framework entry files (excluded from dead export detection)
  framework_files:
    - "page.tsx"
    - "layout.tsx"
    - "route.ts"
    - "middleware.ts"

  # Framework-consumed export names
  framework_exports:
    - "default"
    - "metadata"
    - "generateMetadata"
    - "GET"
    - "POST"

# Path compression overrides
path_symbols:
  "/src/": "/"
  "/components/": "/c/"
  "/lib/": "/l/"
  # Nuxt would add:
  # "/composables/": "/co/"
  # "/server/": "/sv/"
```

**Files to modify:**
- `security_audit.py`: `_discover_entry_points()` reads from config instead of hardcoded patterns
- `dead_exports.py`: `DEFAULT_ENTRY_PATTERNS` and `FRAMEWORK_EXPORT_NAMES` loaded from config
- `baseplain` main script: `symbol_map` loaded from config with fallback to current defaults
- `call_graph.py`: `_NEXTJS_NOISE` becomes configurable (with Next.js as default)

### Phase 3: AI Pipeline Adapters (LOW PRIORITY, HIGH EFFORT)

`ai_pipeline.py` is the most BXFlow-specific module. For portability, it needs to support different AI SDK patterns:

- **Gemini function calling** (current): prompt registry + tool declarations + executor registry
- **OpenAI function calling**: tools defined inline or in separate files, no executor registry pattern
- **Anthropic tool_use**: similar to OpenAI but different shape
- **Vercel AI SDK**: `tools` object with `zod` schemas, `execute` functions inline
- **LangChain**: agents with tool arrays

This is genuinely hard because each SDK has a completely different wiring pattern. Recommended approach: make `ai_pipeline.py` load "pipeline adapters" from `.baseplain/ai_pipeline_adapter.py` — a user-supplied Python file that implements a `discover_pipelines(scan_root) -> Dict` interface.

**Defer this to Phase 3.** The ROI is low because most projects use one AI SDK, and the current implementation is useful as a reference for building project-specific adapters.

### Phase 4: Auto-Detection (NICE TO HAVE)

Add `--init-config` that scans the project and auto-generates `.baseplain/sinks.yaml` + `.baseplain/framework.yaml`:

1. Check `package.json` for ORM/framework:
   - `@prisma/client` -> Prisma sink patterns
   - `@supabase/supabase-js` -> Supabase patterns
   - `drizzle-orm` -> Drizzle patterns
   - `mongoose` -> Mongoose patterns
   - `next` -> Next.js framework config
   - `express` -> Express framework config
   - `fastify` -> Fastify config
   - `hono` -> Hono config
2. Generate config files with detected patterns pre-filled
3. User reviews and customizes

---

## What This Means for "Works With Any Stack"

| Feature | Today | After Phase 1 | After Phase 2 |
|---------|-------|---------------|---------------|
| Codemap | Any TS | Any TS | Any TS |
| Dead exports | Next.js | Next.js | Any framework |
| Call graph | Any TS (Next.js noise filter) | Any TS | Any TS |
| Trace | Any TS | Any TS | Any TS |
| Impact analysis | Any TS | Any TS | Any TS |
| Type flow | Any TS | Any TS | Any TS |
| Security audit | Next.js + Prisma | Any ORM | Any framework + ORM |
| Mutations | Next.js + Prisma | Any ORM | Any framework + ORM |
| Data flow | Prisma sinks | Any ORM | Any ORM |
| Annotation system | Any TS | Any TS | Any TS |
| Boundary enforcement | Any TS | Any TS | Any TS |
| AI pipeline | BXFlow Gemini | BXFlow Gemini | Pluggable |

**Phase 1 alone gets you 80% of the portability win.** The sink registry is the single highest-leverage change. Security audit, mutations, and data flow all read from the same sink patterns, so one config file fixes three features.

**Phase 2 is needed for framework portability** (Express, Fastify, Hono entry points and dead export exclusions).

**Phase 3 (AI pipeline) can wait** — it's the most niche feature and hardest to generalize.

---

## File-Level Change Summary

| File | Phase | What Changes |
|------|-------|-------------|
| NEW: `baseplain_lib/sink_registry.py` | 1 | Pattern matcher + YAML loader |
| NEW: `.baseplain/sinks.yaml.example` | 1 | Example config with Prisma + Supabase + Drizzle |
| NEW: `.baseplain/framework.yaml.example` | 2 | Example config with Next.js + Express + Fastify |
| `mutations.py` | 1 | Replace 5 frozensets + `_is_prisma_chain()` with registry lookups |
| `data_flow.py` | 1 | Replace duplicated Prisma constants + sink detection with registry |
| `security_audit.py` | 1+2 | Replace `_find_sinks()` + `_discover_entry_points()` + `VALIDATION_PATTERNS` |
| `dead_exports.py` | 2 | Load entry patterns from framework config |
| `validate_annotations.py` | 2 | Load `KNOWN_DOMAINS`, `SKIP_IMPORT_PATTERNS`, `_NPM_PACKAGES` from config |
| `call_graph.py` | 2 | Make `_NEXTJS_NOISE` configurable |
| `baseplain` main | 2 | Load `symbol_map` from config, add `--init-config` flag |
| `ai_pipeline.py` | 3 | Pluggable adapter interface |

**Lines of code estimate:**
- Phase 1: ~300 lines new (`sink_registry.py`), ~200 lines modified across 3 files
- Phase 2: ~150 lines new (config loading), ~100 lines modified across 4 files  
- Phase 3: ~400 lines (adapter interface + refactor of `ai_pipeline.py`)
