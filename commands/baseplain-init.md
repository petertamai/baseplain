# /baseplain-init — Project Intelligence Init for baseplain

When invoked, run a comprehensive AI-powered discovery scan of the current project.
Generate all `.baseplain/` config files needed by baseplain's analysis tools.

**Why this matters:** Every tool (security audit, tenant isolation, mutations, data flow)
uses these configs to understand THIS project's specific patterns — eliminating the
false positives that come from generic defaults.

---

## Step 0: Find the source directory and file extensions

```bash
ls -d src/ app/ backend/src/ packages/*/src/ lib/ 2>/dev/null
find . -name "*.ts" -not -path "*/node_modules/*" -not -path "*/.next/*" | head -3
find . -name "*.js" -not -path "*/node_modules/*" -not -path "*/.next/*" | head -3
```

| Structure | Scan root |
|-----------|-----------|
| `src/` exists | `./src` |
| `backend/src/` exists | `./backend/src` |
| `app/` exists, no `src/` | `./app` |
| None of the above | `.` |

| Files found | Extension flag |
|------------|---------------|
| `.ts`/`.tsx` only | (none needed) |
| Only `.js`/`.jsx` | `-e .js .jsx` |
| Mixed | `-e .ts .tsx .js .jsx` |

Store SCAN_ROOT and EXT_FLAG — use in every subsequent command.

---

## Step 1: Run --stack-discover (REPLACES manual package.json reading)

This is the most important step. Run the mechanical stack detector first — it replaces
Steps 1 and 2 from the old process entirely.

```bash
baseplain <SCAN_ROOT> <EXT_FLAG> --light --stack-discover 2>&1
```

This scans `package.json` + config files + file patterns and reports:
- **Framework** — with router variant (Next.js App Router vs Pages Router, etc.)
- **ORM** — with config file evidence (prisma/schema.prisma, drizzle.config.ts)
- **Validation library** — Zod, Joi, Yup, Valibot, etc.
- **Full ecosystem** — Auth provider, Email, Queue, Cache/KV, Payments, Storage, Observability, AI, State, Testing, i18n...
- **Cross-tool hints** — ready-to-paste additions for `security.yaml` and `tenant.yaml`
- **Suggested `stack.json`** — the exact file content to write

**Read the output carefully:**
- Use the suggested `stack.json` content to write `.baseplain/stack.json` (Step 5)
- Copy the `→ security.yaml additions` section into `.baseplain/security.yaml` (Step 11)
- Copy the `→ tenant.yaml additions` (exempt routes) into `.baseplain/tenant.yaml` (Step 10)
- Note the detected auth provider — use its `session_pattern` in Step 6

If the ecosystem section shows state management (Zustand/Redux): also run `--mutations-discover` (Step 13) to extract action names.

**Then write the file directly:**
```bash
baseplain <SCAN_ROOT> <EXT_FLAG> --light --stack-discover --write 2>&1
```

The `--write` flag writes `.baseplain/stack.json` immediately. You can then manually add `custom_state_methods`, `known_domains`, and other project-specific fields.

---

## Step 2: Detect custom state management (for stack.json)
<!-- Note: old "Step 2: Detect stack" and "Step 3: Read package.json" replaced by Step 1 --stack-discover -->

```bash
grep -rn "create(" <SCAN_ROOT> --include="*.ts" --include="*.tsx" --include="*.js" | grep -i "zustand\|store\|slice" | head -10
```

If Zustand/Redux stores found, read those files. Extract method names that call `set()`.
These become `custom_state_methods`.

---

## Step 3: Detect domains (for stack.json)

```bash
baseplain <SCAN_ROOT> <EXT_FLAG> --light --group-by domain 2>/dev/null | grep "^=== "
```

If domains found → `known_domains`. If none → omit.

---

## Step 5: Write .baseplain/stack.json

```bash
mkdir -p <SCAN_ROOT>/.baseplain
```

Write `<SCAN_ROOT>/.baseplain/stack.json`:

```json
{
  "stack": {
    "framework": "<detected>",
    "orm": "<detected or array>",
    "validation": "<detected or array>"
  },
  "custom_state_methods": ["<extracted>"],
  "known_domains": ["<extracted>"]
}
```

Omit `custom_state_methods` if empty. Omit `known_domains` if no annotations.

---

## Step 6: Discover auth & permission architecture (for tenant.yaml + security.yaml)

### 6a: Find what auth functions are called in route/controller handlers

For Next.js:
```bash
grep -rn "await " <SCAN_ROOT>/app/api --include="*.ts" 2>/dev/null | grep -i "session\|auth\|member\|admin\|user\|token\|verif" | grep -v "//\|\.spec\.\|\.test\." | head -40
```

For Express:
```bash
grep -rn "req\.\|middleware\|passport\|jwt\|bearer" <SCAN_ROOT> --include="*.js" --include="*.ts" | grep -v "node_modules\|test\|spec" | grep "auth\|verify\|session\|user" | head -40
```

### 6b: Read a representative route file to understand auth pattern

Pick the most-used auth function from 6a. Read a route file that uses it:

```bash
grep -rn "<AUTH_FUNCTION>" <SCAN_ROOT> --include="*.ts" --include="*.js" -l | head -1 | xargs head -80
```

Look for:
- How is the auth result stored? (`const session = await auth.api.getSession(...)` → session object)
- How is the user/tenant ID extracted? (`const userId = session.user.id` → anchor = `session.user.id`)
- What happens if auth fails? (`if (!session) return NextResponse.json(..., { status: 401 })`)

### 6c: Detect admin/privileged patterns

```bash
find <SCAN_ROOT> -path "*admin*" -name "*.ts" 2>/dev/null | head -3 | xargs head -40 2>/dev/null
grep -rn "requireAdmin\|isAdmin\|checkAdmin\|adminOnly\|ADMIN" <SCAN_ROOT> --include="*.ts" --include="*.js" | grep -v "test\|spec\|node_modules" | head -15
```

Identify: function name, does it return a user object or throw?

### 6d: Detect member/organization/tenant scope variants

```bash
grep -rn "getMember\|getOrg\|getTenant\|memberContext\|orgContext" <SCAN_ROOT> --include="*.ts" --include="*.js" | grep -v "test\|spec" | head -15
```

For each variant, read one file to determine anchor path (`member.id`, `org.id`, etc.).

### 6f: Detect LOCAL wrapper functions that call auth (CRITICAL — do not skip)

Many projects define per-file or per-directory helper functions that wrap the real auth call.
These are NOT in shared libs — they are `async function verifyAuth()` / `async function checkSession()`
defined at the top of the route file itself. The tool will NOT detect auth if these are missing from tenant.yaml.

```bash
# Find local async helpers that wrap auth functions — defined inside route/api files
grep -rn "^async function\|^export async function" <SCAN_ROOT>/app/api --include="*.ts" 2>/dev/null | grep -iv "get\|post\|put\|delete\|patch\|head\|options" | head -30
```

```bash
# For Express — find local middleware/guard functions
grep -rn "^async function\|^function\|^const.*= async" <SCAN_ROOT> --include="*.js" --include="*.ts" | grep -i "verify\|check\|guard\|auth\|require\|ensure" | grep -v "node_modules\|test\|spec" | head -30
```

For each unique helper name found, read ONE representative file to confirm:
- Does the helper call a known auth function internally?
- Does it return a user/member/session object, or throw/redirect on failure?
- Is it defined per-file (common in admin/* routes) or imported from a shared module?

**Add ALL such wrappers to `auth_functions` in tenant.yaml**, even if they are just local helpers.
The tool scans function body text — it needs the exact name as it appears in the route handler.

Example: if every admin route file defines `async function verifyAdmin()` that calls `getCurrentUser()` and checks `user.role === 'admin'` → add it as `{name: verifyAdmin, anchor: user.id, scope: ADMIN_EXEMPT}`.

### 6g: Detect system/cron routes with no user scope (for exempt_routes in tenant.yaml)

These are routes called by a cron scheduler or internal system, authenticated by a secret key,
not by a user session. They intentionally have no userId — they operate globally.

```bash
grep -rn "CRON_SECRET\|X-Cron-Secret\|cron.secret\|WEBHOOK_SECRET\|x-webhook-secret\|INTERNAL_SECRET" <SCAN_ROOT> --include="*.ts" --include="*.js" | grep -v "test\|spec\|node_modules" | head -15
```

```bash
# Also find /cron/ and /webhooks/ route directories
find <SCAN_ROOT> -type d -name "cron" -o -type d -name "webhooks" -o -type d -name "internal" 2>/dev/null
```

Add the directory path prefixes to `exempt_route_prefixes` in tenant.yaml.
Example: `app/api/cron/` — all routes here are system-level, no user scope needed.

### 6e: Detect global middleware auth coverage

For Next.js:
```bash
cat <SCAN_ROOT>/../middleware.ts 2>/dev/null || cat <SCAN_ROOT>/middleware.ts 2>/dev/null | head -60
```

For Express:
```bash
grep -rn "app\.use\|router\.use" <SCAN_ROOT> --include="*.ts" --include="*.js" | grep -i "auth\|session\|jwt\|bearer\|verif" | head -10
```

If middleware enforces auth globally for all API routes → set `middleware_auth_coverage` in security.yaml.

---

## Step 7: Discover model ownership patterns (for tenant.yaml)

### 7a: Read the database schema to find owned vs global models

For Prisma:
```bash
find . -name "schema.prisma" -not -path "*/node_modules/*" | head -1 | xargs cat 2>/dev/null
```

For Mongoose:
```bash
grep -rn "Schema\({" <SCAN_ROOT> --include="*.js" --include="*.ts" | grep -v "test\|spec" | head -20
```

Identify: which models have a `userId`/`user_id`/`memberId`/`member_id`/`organizationId` field.
Models WITHOUT such a field are candidates for `exempt_models`.

### 7b: Confirm ownership field names from actual WHERE clauses

```bash
grep -rn "where:" <SCAN_ROOT> --include="*.ts" --include="*.js" | grep -i "userid\|user_id\|memberid\|member_id\|organizationid\|tenantid\|ownerid" | grep -v "test\|spec\|node_modules" | head -25
```

Extract: the actual field names used per model (e.g., `card` uses `member_id`, `business_profile` uses `userId`).

### 7c: Identify exempt/global models (catalog, config, public data)

From schema analysis, list models that:
- Have NO ownership field (no userId, memberId, etc.)
- Are clearly configuration/catalog data (plan, theme, feature flags, etc.)
- Are publicly readable (no auth needed)

Common exempt patterns: `plan`, `theme`, `feature`, `package_feature`, `subscription_plan`,
`translation`, `config`, `setting` (when not per-user), `tag`, `category`.

---

## Step 8: Discover validation patterns (for security.yaml)

### 8a: Find custom validation functions

```bash
grep -rn "function.*[Vv]alidat\|function.*[Ss]anitiz\|function.*[Cc]heck\|function.*[Vv]erif\|function.*[Pp]ars" <SCAN_ROOT> --include="*.ts" --include="*.js" | grep -v "test\|spec\|node_modules" | head -20
```

Also:
```bash
grep -rn "export.*function\|export const" <SCAN_ROOT>/lib --include="*.ts" --include="*.js" 2>/dev/null | grep -i "valid\|sanitiz\|check\|guard\|verify" | head -20
```

### 8b: Find how validation is applied in handlers

```bash
grep -rn "\.parse\b\|\.safeParse\b\|\.validate\b\|Schema\b\|schema\b" <SCAN_ROOT>/app/api --include="*.ts" 2>/dev/null | grep -v "test\|spec" | head -20
```

Look for project-specific schema names (e.g., `CreateBusinessProfileSchema.safeParse`,
`loginSchema.parse`, etc.). These tell you the naming convention.

### 8c: Find known-safe sink patterns (non-dangerous outputs)

```bash
grep -rn "logger\.\|console\.\|captureException\|Sentry\.\|metrics\.\|telemetry\.\|analytics\." <SCAN_ROOT> --include="*.ts" --include="*.js" | grep -v "test\|spec\|node_modules" | head -10
```

These are logging/telemetry patterns that should NOT be flagged as security sinks.

### 8d: Find trusted data sources

Look for: what does auth give you that's trusted?
```bash
grep -rn "session\.user\.\|session\.userId\|req\.user\.\|ctx\.user\.\|context\.user\." <SCAN_ROOT> --include="*.ts" --include="*.js" | grep -v "test\|spec" | head -10
```

---

## Step 9: Discover custom event/queue/cache patterns (for stack.json extensions)

```bash
# Event patterns
grep -rn "\.emit\b\|eventBus\.\|EventEmitter\|pubsub\." <SCAN_ROOT> --include="*.ts" --include="*.js" | grep -v "test\|spec\|node_modules" | head -10

# Queue patterns
grep -rn "\.add\b\|\.addBulk\|Queue\b\|worker\b\|Bull\b\|BullMQ" <SCAN_ROOT> --include="*.ts" --include="*.js" | grep -v "test\|spec\|node_modules" | head -10

# Cache patterns (beyond built-in Redis detection)
grep -rn "\.set\b\|\.del\b\|cache\.\|Cache\b\|memcached\|redis" <SCAN_ROOT> --include="*.ts" --include="*.js" | grep -v "test\|spec\|node_modules" | grep -v "^.*//.*$" | head -10
```

---

## Step 10: Write .baseplain/tenant.yaml

Based on Steps 6-7, write `<SCAN_ROOT>/.baseplain/tenant.yaml`.

**Format:**
```yaml
# Tenant isolation config — generated by /baseplain-init
# Auth functions that establish the authenticated principal

auth_functions:
  - name: <actual function name from Step 6a/6b>
    anchor: <actual anchor path, e.g. session.user.id>
    scope: ""               # leave empty for normal user scope
  - name: <admin function from Step 6c>
    anchor: <admin anchor>
    scope: ADMIN_EXEMPT     # admin routes: bypass tenant scoping checks
  # Add one entry per auth variant found (member, org, etc.)

# Field names that link records to the authenticated user
# Only needed when the field name is NOT userId/user_id
ownership_fields:
  <model_name>: <field_name>   # e.g.  card: member_id
  # Add one per model with a non-standard ownership field

# Models that have NO user ownership (global/catalog data)
exempt_models:
  - <model>   # e.g. plan, theme, subscription_plan

rls_middleware: false   # true if database handles row-level security
trace_depth: 3
```

**Rules:**
- Only include `ownership_fields` entries where the field is NOT `userId`/`user_id` (those are the default)
- `exempt_models` should include models from schema that have no ownership field
- If a function throws/redirects without returning a user object → scope: ADMIN_EXEMPT
- Use the EXACT function name as it appears in the route files (e.g. `auth.api.getSession`, not just `getSession`)
- **Include ALL local wrapper functions** found in Step 6f — not just shared lib functions. Local wrappers defined per-file must be in this list or the tool will report "no auth found"
- `exempt_route_prefixes`: list directory path prefixes for cron/webhook/system routes that intentionally have no user auth

---

## Step 11: Write .baseplain/security.yaml

Based on Steps 6 and 8, write `<SCAN_ROOT>/.baseplain/security.yaml`.

**Format:**
```yaml
# Security audit config — generated by /baseplain-init
# Teaches --security-audit about this project's specific patterns

# Additional validation patterns beyond what the ORM/framework preset provides
# Format: exact substring that appears on a validation line
custom_validators:
  - "<FunctionName>Schema.safeParse("    # e.g. CreateUserSchema.safeParse(
  - "<functionName>Schema.parse("
  - "validate<EntityName>("
  # Add any custom validation functions found in Step 8a/8b

# Data that comes from the auth system and is therefore trusted (not user-controlled)
# The security audit will NOT flag these as untrusted input
trusted_sources:
  - "session.user.id"      # from verified session
  - "session.user.email"
  # Add whatever the auth function returns that is server-verified

# Function call patterns that are NOT security sinks (logging, telemetry)
# The security audit will ignore writes to these
safe_sinks:
  - "logger."
  - "console."
  - "captureException("
  - "Sentry."
  # Add project-specific logging/telemetry patterns from Step 8c

# If true: ALL routes under this path are auth-protected by middleware
# Security audit will not flag missing auth for routes under this prefix
middleware_auth_coverage: false   # or e.g. "app/api/" if middleware.ts covers it

# Auth guard functions — security audit knows these establish authentication
auth_guards:
  - "<requireAuth function name>"
  # Add functions that throw 401/403 when auth is missing
```

**Rules:**
- `custom_validators`: include the `(` at the end so it matches a call, not a declaration
- `trusted_sources`: use the exact accessor path seen in the code (`session.user.id` not `userId`)
- `safe_sinks`: use the prefix before the method name (e.g. `logger.` matches `logger.info`, `logger.error`, etc.)
- `middleware_auth_coverage`: a path prefix string, or `false` if auth is per-route only
- Omit any section that is empty (don't include key with empty list)

---

## Step 12: Extend stack.json with custom event/queue/cache patterns (AI pass)

If custom patterns were found in Step 9, extend the existing `stack.json`:

```json
{
  "stack": { "..." },
  "custom_state_methods": ["..."],
  "custom_event_patterns": ["eventBus.emit(", "this.emit("],
  "custom_queue_patterns": ["notificationQueue.add(", "emailQueue.add("],
  "custom_cache_patterns": ["redisClient.set(", "cache.set("]
}
```

Only add keys that have actual patterns found. Do NOT add empty arrays.

---

## Step 13: Run --mutations-discover to catch cache/queue/state patterns AI may have missed

After writing stack.json, run the mechanical discovery tool:

```bash
baseplain <SCAN_ROOT> <EXT_FLAG> --light --mutations-discover 2>&1
```

This scans all files in seconds and reports:
- **Cache/Redis client aliases** — vars importing Redis/Upstash/ioredis under non-standard names (e.g. `kv`, `cache`, `store`) not in built-in detection. Mutations will then track `.set()`/`.del()` etc. on these.
- **DB client aliases** — Prisma/Drizzle clients wrapped under non-standard var names (e.g. `client`, `prismaClient`) detected from `new PrismaClient()` / `drizzle()` assignments.
- **Queue instances** — BullMQ/queue instances with non-obvious names (not containing 'queue') like `mailer = new Queue('emails')`. Mutations will track `.add()` on these.
- **Event emitter instances** — `EventEmitter`/`mitt`/`emittery` instantiations under custom var names.
- **Zustand/Redux state methods** — Store actions extracted from `createSlice` reducers and Zustand `create()` stores.

**If patterns are found:** merge the suggested JSON into `.baseplain/stack.json` at the top level (alongside the `"stack"` key).
**If nothing is found:** built-in ORM/cache/queue detection covers the project — no additions needed.

Re-run `--mutations <someFunction> --file <route>` to verify previously-missed writes are now detected.

---

## Step 15: Run --tenant-discover to catch local wrappers AI may have missed

After writing tenant.yaml, run the mechanical discovery tool to find any local auth
wrapper functions that the grep-based steps above may have missed:

```bash
baseplain <SCAN_ROOT> <EXT_FLAG> --light --tenant-discover 2>&1
```

This scans all route files in seconds and reports:
- Local `async function` definitions that call known auth functions but are NOT in tenant.yaml
- System/cron routes using `CRON_SECRET`/`WEBHOOK_SECRET` (no user auth by design)

**If wrappers are found:** add the suggested YAML snippets to `.baseplain/tenant.yaml`
under `auth_functions`. Read the output — it gives you the exact YAML to paste.

**If system routes are found:** add the suggested `exempt_route_prefixes` list to
`.baseplain/tenant.yaml`. Use the parent directory prefix (e.g. `app/api/cron/` covers
all cron routes, not per-file).

Re-run `--tenant-discover` after updating until it reports no unknown wrappers.
This is the step that eliminates the false-positive "no auth found" class of CRITICALs.

---

## Step 16: Run --security-discover to catch patterns AI may have missed

After writing security.yaml, run the mechanical discovery tool to verify completeness:

```bash
baseplain <SCAN_ROOT> <EXT_FLAG> --light --security-discover 2>&1
```

This scans all files in seconds and reports:
- **Auth guards** — local `verify*/require*/check*` functions that throw/redirect on failure
- **Custom validators** — project-specific `.parse(`/`.safeParse(`/`.validate(` schema calls not in presets
- **Safe sinks** — logging/telemetry library instances detected from imports (winston, pino, Sentry, etc.)
- **Trusted sources** — session/JWT-derived variable patterns found across route files

**If new patterns are found:** merge the suggested YAML into `.baseplain/security.yaml`.
- Auth guards and custom validators: critical for reducing false-positive CRITICALs
- Safe sinks (e.g. `logStripe.`, `logCdnPurge.`): project-specific logger variables that the tool would otherwise flag
- Trusted sources: adds project-specific auth-derived variables beyond the common defaults

Re-run `--security-audit` after updating to verify the false positive count drops.
Re-run `--security-discover` until it reports only patterns already in security.yaml.

---

## Step 17: Verify all three tools

```bash
# Stack config loads
baseplain <SCAN_ROOT> <EXT_FLAG> --light --dead-exports 2>&1 | head -3

# Tenant isolation — should show 0 false positives now
baseplain <SCAN_ROOT> <EXT_FLAG> --light --tenant-isolation 2>&1 | grep -E "handlers|CRITICAL|HIGH|WARNING|RESULT"

# Security audit
baseplain <SCAN_ROOT> <EXT_FLAG> --light --security-audit 2>&1 | grep -E "Entry|CRITICAL|HIGH|WARNING|passed"
```

Tenant isolation CRITICAL count should be low (real issues only, not auth-pattern misses).
If still high, re-run `--tenant-discover` — there may be more unregistered wrappers.
If security audit CRITICAL is high, re-run `--security-discover` — there may be more validators/guards to add.

---

## Step 18: Report to user

Tell them:

1. **Scan root:** `<path>`  `Extensions:` `.ts .tsx` / mixed
2. **Stack detected:** framework + ORM + validation
3. **Configs written:**
   - `.baseplain/stack.json` — framework/ORM/validation + custom state/event/queue/cache/redis/queue client names
   - `.baseplain/tenant.yaml` — `N` auth functions, `N` ownership fields, `N` exempt models, `N` exempt prefixes
   - `.baseplain/security.yaml` — `N` custom validators, `N` auth guards, `N` safe sinks, `N` trusted sources
4. **Auth patterns found:** list all function names → anchor paths (including local wrappers from --tenant-discover)
5. **Exempt models:** list what was identified as global/catalog
6. **System routes excluded:** list any cron/webhook prefixes added to exempt_route_prefixes
7. **Mutations mechanical scan:** what --mutations-discover found (Redis aliases, queue instances, Zustand actions)
8. **Security patterns mechanical scan:** what --security-discover found vs. what was already in security.yaml
9. **Remind:** commit all three files — the whole team benefits, and re-run `/baseplain-init` when auth patterns change

---

## Config file reference

### stack.json — consumed by: ALL tools (loaded via SinkRegistry)
```json
{
  "stack": { "framework": "nextjs", "orm": "prisma", "validation": "zod" },
  "custom_state_methods": ["setUser", "clearCart"],
  "known_domains": ["auth", "billing", "shop"],
  "custom_event_patterns": ["eventBus.emit("],
  "custom_queue_patterns": ["emailQueue.add("],
  "custom_cache_patterns": ["localCache.set("]
}
```

### tenant.yaml — consumed by: --tenant-isolation
```yaml
auth_functions:
  - name: auth.api.getSession
    anchor: session.user.id
    scope: ""
  - name: requireAdmin
    anchor: user.id
    scope: ADMIN_EXEMPT
ownership_fields:
  card: member_id
exempt_models: [plan, theme, subscription_plan]

# Route path prefixes that have NO user auth by design (cron, webhooks, system)
# All routes under these prefixes are skipped by tenant isolation checks
exempt_route_prefixes:
  - "app/api/cron/"
  - "app/api/webhooks/"

rls_middleware: false
trace_depth: 3
```

### security.yaml — consumed by: --security-audit
```yaml
custom_validators:
  - "CreateUserSchema.safeParse("
trusted_sources:
  - "session.user.id"
safe_sinks:
  - "logger."
  - "captureException("
middleware_auth_coverage: false
auth_guards:
  - "requireAuth"
```
