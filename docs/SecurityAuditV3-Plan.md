# Security Audit V3 — Cross-File Validation Detection

## Edge Case Findings (Verified Against Accware.ai — 775 JS files)

### Finding 1: Import patterns are DESTRUCTURED, not default
- 5/6 route files use: `const { create, update, delete } = require('../controllers/X.controller')`
- Only 1 uses default import: `const botController = require('../controllers/bot.controller')`
- **Impact on plan:** `local_name == original_name` in the symbol table. Easy to match on route lines. No need for complex default-import resolution for most cases.

### Finding 2: 90% of CRITICALs have NO route-level validation middleware
- Sampled 10 of the 56 CRITICALs. 9/10 have zero validation middleware in routes.
- Only the **menu routes** (`menu/item.routes.js`, `menu/variant.routes.js`, etc.) use dedicated validation middleware (`validateMenuItem`, `validateCategory`, `validateVariant`, `validateSection`, `validateSauce`, `validateSettings`, `validateTranslation`, `validateObjectId`, `validateReorderArray`).
- The rest have only `protect` + `authorize()` + `requireModule()` — auth/permissions, NOT input validation.
- **Revised estimate:** Middleware detection fixes **~5-6 CRITICALs**, not 10-15.

### Finding 3: NO industry validation libraries
- Zero Joi, Zod, Celebrate, or express-validator usage in route files.
- Custom middleware exists only for: menu routes (validateMenu.js), file uploads (uploadValidator.middleware.js), and input sanitization (only on PDPA/security routes).
- **Impact:** The `MIDDLEWARE_VALIDATION_PATTERNS` list in the plan can be simplified. No need for Celebrate/express-validator patterns. Focus on: function names containing `validat` or `sanitiz`, plus `pick()`.

### Finding 4: Mongoose schema validation IS meaningful
- All 3 models checked have: `required`, `enum`, `min`/`max`, `maxlength` constraints.
- `strict: true` is Mongoose default → strips unknown fields silently.
- Pre-save hooks do additional logic (e.g., Branch model enforces single default per merchant).
- **Impact:** Mongoose downgrade from CRITICAL to WARNING is JUSTIFIED. ~33 of 56 CRITICALs are `.create()` or `.save()` DB WRITEs that hit Mongoose models with schema constraints.

### Finding 5: Route definitions are both single-line and chained
- Single: `router.post('/', authorize('admin', 'manager'), createCampaign);`
- Chained: `router.route('/').get(getItems).post(validateMenuItem, createItem);`
- Chained: `router.route('/:id').put(validateObjectId('id'), validateVariant, updateVariant)`
- **Impact:** Middleware scanner must handle BOTH formats. For chained routes, the validation middleware and handler are on the same `.post(...)` or `.put(...)` call, not the `router.route()` line.

### Finding 6: ~5 route files have inline handlers
- `alert.routes.js`, `approval.routes.js`, `auditLog.routes.js`, `category.routes.js`, `ai.routes.js`
- Pattern: `router.post('/', async (req, res) => { ... })` — handler defined in-place
- **Impact:** These are already detected as entry points by the current audit (they access `req.body`). No change needed for middleware detection — inline handlers don't HAVE middleware chains to check.

### Finding 7: Symbol table reverse_imports WORKS
- `--trace "createCampaign"` correctly shows: export at `campaign.controller.js:91`, import at `campaign.routes.js:11`, usage at `campaign.routes.js:20`
- `--impact "createCampaign"` shows: consumer at `campaign.routes.js:20` with full route line code
- **Impact:** The plan's approach of using `symbol_table.get_importers_of()` is CONFIRMED working.

### Finding 8: No barrel files for controllers
- No `controllers/index.js` exists. All controllers imported directly.
- **Impact:** Removes an edge case from the plan. No barrel resolution needed.

### Finding 9: Mount-level middleware in server.js
- `app.use('/api/campaigns', requireModule('automation'), campaignRoutes)`
- Some routes have `requireModule()` applied at mount level, not at individual route level.
- **Impact:** These are auth/permission checks, NOT input validation. Don't affect the plan.

---

## Revised Impact Estimate

| Component | CRITICALs Fixed | How |
|-----------|----------------|-----|
| Mongoose downgrade to WARNING | ~28-33 | All `.create()` and `.save()` DB WRITE sinks |
| Middleware detection → PASSED | ~5-6 | Menu route validation middleware only |
| **Total reduction** | **~33-39** | |

### Expected Result After Implementation

| Metric | Current (v2) | After (v3) | Change |
|--------|-------------|------------|--------|
| CRITICAL | 56 | ~20-23 | -60% |
| WARNING | 59 | ~87-92 | +47% (Mongoose downgrades) |
| PASSED | 321 | ~326-329 | +2% (middleware-validated) |
| False positive rate | ~30% | ~10-15% | Major improvement |

---

## Revised Implementation Plan

### Component A: Middleware-Chain Resolution (5-6 CRITICALs)

**New function:** `_build_middleware_map(entries, symbol_table, scan_root)`

Called once from `security_audit()` between step 1 (discovery) and step 2 (auditing).

**Algorithm:**
```
1. Collect unique controller files from entry points
2. For each controller file:
   a. Get importers via symbol_table.get_importers_of(ctrl_file)
   b. Filter to route files only (is_route_file())
   c. Read route file (cached, max 30KB)
   d. For each export of the controller file:
      - Search route lines for the function name
      - On matching lines, scan for validation middleware:
        * Any function name containing 'validat' or 'sanitiz' (case-insensitive)
        * 'pick(' or 'sanitizeBody(' or 'checkSchema('
      - Handle BOTH formats:
        * Standard: router.post('/', validateX, handler)
        * Chained:  .post(validateX, handler)
   e. Store in map: (ctrl_file, func_name) → [middleware_hits]
3. Return the map
```

**Data structure:**
```python
middleware_map: Dict[Tuple[str, str], List[Dict]]
# Key: (absolute_controller_path, function_name)
# Value: [{'middleware': 'validateMenuItem', 'route_file': 'routes/menu/item.routes.js', 'line': 48}]
```

**Route line scanning detail:**

For standard routes: `router.post('/', authorize('admin'), validateMenuItem, createItem);`
- Find `createItem` on the line
- Scan tokens before `createItem` for validation patterns
- Match: `validateMenuItem` contains 'validat' → HIT

For chained routes: `.post(validateObjectId('id'), validateVariant, updateVariant)`
- Find `updateVariant` on the line (or within 2 lines, since chained routes span lines)
- Scan for validation patterns
- Match: `validateVariant` contains 'validat' → HIT
- Match: `validateObjectId` contains 'validat' → HIT

**Performance:**
- Reads at most ~111 route files (one per unique route file), cached
- Each file read capped at 30KB
- Total: ~3.3MB I/O, negligible

**Backwards compatibility:**
- Returns `{}` when `_reg.handler_names` is non-empty (Next.js/SvelteKit)
- BXFlow/Mark2Doc completely unaffected

### Component B: Mongoose Sink ORM Tagging (~28-33 CRITICALs)

**Step B1: Track ORM origin per text marker (sink_registry.py)**

```python
# In SinkRegistry._build():
self.active_orms = orm_names  # e.g., ['mongoose']
self.db_text_marker_to_orm = {}
for orm in orm_names:
    preset = ORM_PRESETS.get(orm, {})
    for marker in preset.get('db_text_markers', []):
        self.db_text_marker_to_orm[marker] = orm

def uses_orm(self, orm_name: str) -> bool:
    return orm_name in self.active_orms
```

**Step B2: Tag sinks with ORM (security_audit.py _find_sinks)**

When creating a DB WRITE sink dict, add `'orm'` key:
```python
sinks.append({
    'line': abs_line,
    'target': f"...",
    'category': 'DB WRITE',
    'code': stripped[:100],
    'orm': _reg.db_text_marker_to_orm.get(matched_marker, 'unknown'),
})
```

For Mongoose specifically: `.create(`, `.save(`, `.insertMany(`, `.findOneAndUpdate(` etc. are ALL Mongoose when the project stack is Mongoose. The sink_registry already knows the ORM from `stack.json`.

**Step B3: Mongoose-only sinks downgrade to WARNING (security_audit.py _audit_entry_point)**

After existing classification logic:
```python
# If no app-level validation AND all DB sinks are Mongoose → WARNING
all_db_sinks_mongoose = (
    _reg and _reg.uses_orm('mongoose') and
    all(s.get('orm') == 'mongoose' for s in sinks if s['category'] == 'DB WRITE') and
    any(s['category'] == 'DB WRITE' for s in sinks)
)

if not has_validation and not has_middleware_validation and sinks:
    if all_db_sinks_mongoose and not any(s['category'] in ('EXTERNAL', 'STATE') for s in sinks):
        severity = 'warning'
        issue = 'Mongoose schema validation only (no app-level validation)\n'
        issue += '         Mongoose enforces required/enum/min/max/strict but not business logic\n'
        issue += '         Recommendation: Add Joi/Zod validation for business rules'
    else:
        severity = 'critical'
        # ... existing critical logic
```

**Why check `not any EXTERNAL/STATE`:** If the function has BOTH Mongoose DB writes AND external API calls or state mutations, the Mongoose schema only covers the DB write. The external/state sinks are still unvalidated → keep as CRITICAL.

**Mongoose-only breakdown of the 56 CRITICALs:**
| Sink Category | Count | After Fix |
|--------------|-------|-----------|
| DB WRITE (Mongoose `.create`/`.save`) | ~33 | → WARNING |
| EXTERNAL (file upload `uploadFile`/`uploadMulterFile`) | ~12 | Stays CRITICAL |
| STATE (`.push()`) | ~10 | Stays CRITICAL |
| Mixed | ~1 | Stays CRITICAL |

### Component C: Classification Logic Update

**New priority order in `_audit_entry_point()`:**

```
1. No sinks?                                    → PASSED (read-only)
2. Middleware validation in route chain?          → PASSED (validated externally)
3. Function body has schema validation?           → existing logic (PASSED or WARNING)
4. Destructuring whitelist detected?              → existing logic (PASSED)
5. No validation + ALL sinks are Mongoose DB?     → WARNING (schema-only)
6. No validation + has EXTERNAL/STATE sinks?      → CRITICAL
7. Validation exists but no length check?         → WARNING (existing)
```

---

## File Changes (Final)

### `sink_registry.py` (+12 lines)
```python
# In _build():
self.active_orms = orm_names                    # +1 line
self.db_text_marker_to_orm = {}                 # +1 line
for orm in orm_names:                           # +4 lines
    preset = ORM_PRESETS.get(orm, {})
    for marker in preset.get('db_text_markers', []):
        self.db_text_marker_to_orm[marker] = orm

# New method:
def uses_orm(self, orm_name: str) -> bool:      # +3 lines
    return orm_name in self.active_orms
```

### `security_audit.py` (~90 lines added/modified)

**New function: `_build_middleware_map()`** (~55 lines)
- Inputs: entries list, symbol_table, scan_root
- Iterates controller files → finds route importers → scans for validation middleware
- Returns: `Dict[Tuple[str, str], List[Dict]]`

**Modified: `security_audit()`** (+3 lines)
- Call `_build_middleware_map()` between step 1 and step 2
- Pass result to `_audit_entry_point()`

**Modified: `_audit_entry_point()`** (~20 lines changed)
- Accept `middleware_map` parameter
- Check middleware validation before body validation
- Check Mongoose-only sinks for WARNING downgrade
- Add `'orm'` key to result for formatter

**Modified: `_find_sinks()`** (+3 lines)
- Add `'orm'` key to DB WRITE sink dicts

**Modified: `format_security_audit()`** (~8 lines)
- Show middleware info in PASSED entries
- Show "Mongoose schema only" context in WARNING entries

### `symbol_table.py` (0 changes)
Already provides `get_importers_of()`, `exports[file]`, `imports[file]`.

---

## Edge Cases Handled

| Edge Case | How Handled |
|-----------|-------------|
| Destructured imports (90% of cases) | `local_name == original_name`, simple text match on route line |
| Default import + dot access (bot.controller) | Iterate controller exports, match `localName.exportName` pattern |
| Chained routes `.post(validate, handler)` | Scan the `.post(...)` segment, not just `router.post(...)` |
| Multiline route definitions | Look at window of 3 lines around the handler reference |
| Inline route handlers | Skip — no controller to look up, already handled by current audit |
| No barrel files | Confirmed N/A — controllers imported directly |
| Mount-level middleware (server.js) | Skip — these are auth/permissions, not input validation |
| Mixed validation per controller | Map is per-function, not per-file |
| Mongoose `.save()` on non-model | ORM tag comes from `db_text_marker_to_orm` mapping — only tags if marker matches Mongoose preset |
| Function has Mongoose + EXTERNAL sinks | `all_db_sinks_mongoose` check excludes if ANY non-DB sink exists → stays CRITICAL |
| Non-Mongoose projects | `uses_orm('mongoose')` returns False → no downgrade, zero impact |
| Next.js/SvelteKit projects | `_build_middleware_map()` returns `{}` when handler_names non-empty |

## Edge Cases NOT Handled (Accepted Limitations)

| Edge Case | Why Accepted |
|-----------|-------------|
| Validation in called utility functions | Would need call graph traversal per entry point — too expensive |
| `input-sanitizer.middleware.js` applied globally | Currently only on PDPA/security routes; if applied globally later, would need server.js mount-level analysis |
| Mongoose `pre('validate')` hooks | Would need to read model files per sink — moderate effort, low ROI since all models already have schema constraints |
| Custom validation in constructor (e.g., `new Model(data)` triggers constructor validation) | Same as Mongoose schema — implicit, not explicit |

---

## Implementation Order

1. **`sink_registry.py`** — Add `active_orms`, `db_text_marker_to_orm`, `uses_orm()`. Safe additive change, zero behavioral impact.
2. **`_find_sinks()` in security_audit.py** — Add `'orm'` key to DB WRITE sinks. Backwards-compatible, existing formatters ignore unknown keys.
3. **`_build_middleware_map()` in security_audit.py** — New function, nothing calls it yet.
4. **`security_audit()` and `_audit_entry_point()`** — Wire everything together. This is the behavioral change.
5. **`format_security_audit()`** — Update messages for Mongoose context and middleware info.
6. **Test** — Run against Accware (expect ~20-23 CRITICAL), BXFlow (expect 14 CRITICAL unchanged), Mark2Doc (expect 8 CRITICAL unchanged).
