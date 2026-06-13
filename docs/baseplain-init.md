# /baseplain-init — Generate .baseplain/stack.json for any TypeScript project

Analyze the target project's package.json and codebase to generate a `.baseplain/stack.json` config file. This tells baseplain which ORM, framework, validation library, and custom patterns to use for security audit, mutation tracking, data flow analysis, and dead export detection.

## Instructions

You MUST follow these steps exactly. Do not skip any step.

### Step 1: Find and read package.json

Read the project's `package.json`. Look in the project root (parent of the scan directory, typically `../package.json` relative to `src/`).

### Step 2: Detect the stack

Check `dependencies` and `devDependencies` for these packages:

**ORM / Database:**
| Package | ORM value |
|---------|-----------|
| `@prisma/client` or `prisma` | `"prisma"` |
| `@supabase/supabase-js` | `"supabase"` |
| `drizzle-orm` | `"drizzle"` |
| `mongoose` | `"mongoose"` |
| `typeorm` | `"typeorm"` |
| `knex` | `"knex"` |
| `kysely` | `"kysely"` |

If multiple ORMs found, use an array: `"orm": ["prisma", "supabase"]`

**Framework:**
| Package | Framework value |
|---------|----------------|
| `next` | `"nextjs"` |
| `express` | `"express"` |
| `fastify` | `"fastify"` |
| `hono` | `"hono"` |
| `@sveltejs/kit` | `"sveltekit"` |

**Validation:**
| Package | Validation value |
|---------|-----------------|
| `zod` | `"zod"` |
| `yup` | `"yup"` |
| `joi` | `"joi"` |
| `valibot` | `"valibot"` |
| `arktype` | `"arktype"` |

If multiple validators found, use an array: `"validation": ["zod", "yup"]`

### Step 3: Detect custom state management patterns

Search the codebase for Zustand stores, Redux reducers, or custom state patterns:

1. Run: `grep -rn "create(" src/ --include="*.ts" --include="*.tsx" | grep -i "zustand\|store\|slice"` 
2. If Zustand stores found, read the store files and extract method names that mutate state (anything that calls `set()` inside the store)
3. These become `custom_state_methods` in the config

Common patterns to look for:
- Zustand: methods inside `create()` that call `set()`
- Redux: action types from slice definitions
- Custom stores: any exported methods that modify internal state

### Step 4: Detect domains (if using @DOMAIN annotations)

Run: `baseplain <scan_root> --light --group-by domain 2>/dev/null | grep "^=== "` 

If domains are found, extract the domain names and add them to `known_domains`.

If no annotations exist, skip this field.

### Step 5: Generate .baseplain/stack.json

Create the directory `.baseplain/` in the scan root if it doesn't exist.

Write `.baseplain/stack.json` with this structure:

```json
{
  "stack": {
    "framework": "<detected>",
    "orm": "<detected or array>",
    "validation": "<detected or array>"
  },
  "custom_state_methods": [
    "<extracted from stores>"
  ],
  "known_domains": [
    "<extracted from annotations>"
  ]
}
```

**Rules:**
- Only include `custom_state_methods` if custom methods were found. Omit the key entirely if empty.
- Only include `known_domains` if @DOMAIN annotations exist. Omit the key entirely if none.
- If no ORM detected, omit `orm` (defaults to prisma).
- If no framework detected, omit `framework` (defaults to nextjs).
- If no validator detected, omit `validation` (defaults to zod).
- If the detected stack is exactly `prisma + nextjs + zod` with no custom patterns, the config file is optional but still useful for documentation.

### Step 6: Verify

Run a quick test to confirm the config loads:

```bash
baseplain <scan_root> --light --dead-exports 2>&1 | head -3
```

You should see: `📦 Loaded stack config: <path>/stack.json`

### Step 7: Report

Tell the user:
- What stack was detected
- What config was generated
- Any custom patterns found
- Remind them to commit `.baseplain/stack.json` to their repo so team members share the same config

---

## Examples

### Minimal (Prisma + Next.js + Zod — the defaults)
```json
{
  "stack": {
    "framework": "nextjs",
    "orm": "prisma",
    "validation": "zod"
  }
}
```

### Supabase project
```json
{
  "stack": {
    "framework": "nextjs",
    "orm": "supabase",
    "validation": "zod"
  }
}
```

### Complex project (multiple ORMs, custom state)
```json
{
  "stack": {
    "framework": "nextjs",
    "orm": ["prisma", "supabase"],
    "validation": ["zod", "yup"]
  },
  "custom_state_methods": [
    "addToCart", "removeFromCart", "updateQuantity",
    "setUser", "clearSession"
  ],
  "known_domains": [
    "auth", "billing", "shop", "inventory", "orders", "admin"
  ]
}
```

### Express + Drizzle + Joi
```json
{
  "stack": {
    "framework": "express",
    "orm": "drizzle",
    "validation": "joi"
  }
}
```

---

## What it enables

With the config in place, baseplain's analysis features automatically adapt:

| Feature | Without config (defaults) | With config |
|---------|--------------------------|-------------|
| `--security-audit` | Finds `prisma.*.create` as DB WRITE | Also finds `supabase.from().insert` |
| `--mutations` | Detects Prisma writes + generic state | Also detects your custom store methods |
| `--data-flow` | Tracks to Prisma sinks | Tracks to any configured ORM sink |
| `--dead-exports` | Excludes Next.js entry files | Excludes your framework's entry files |
| `--validate-annotations` | Uses hardcoded domain list | Uses your project's actual domains |

## Supported presets in sink_registry.py

**ORMs:** prisma, supabase, drizzle, mongoose, typeorm, knex, kysely
**Frameworks:** nextjs, express, fastify, hono, sveltekit  
**Validators:** zod, yup, joi, valibot, arktype
