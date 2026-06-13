---
name: baseplain
description: Use when investigating, tracing, understanding, or mapping a TypeScript/JavaScript/TSX codebase — finding where a symbol or class method is used, what breaks if you change an export, building a call graph, tracking what a function mutates, auditing security/data-flow, or getting the whole codebase structure in one compressed map. Run this BEFORE grepping or reading files one-by-one. Drives the `baseplain` CLI (`pip install baseplain`).
---

# baseplain — code intelligence for TypeScript/JavaScript

When you need to understand, trace, or change a TS/JS/TSX codebase, run a `baseplain`
command **first** — before Grep, before reading files one at a time. It returns exact
line numbers and complete cross-file results in a single call.

> **Prerequisite:** this skill runs the `baseplain` CLI. If `baseplain: command not
> found`, install it once: `pip install baseplain` (macOS/Linux/Windows; pulls all
> deps). The bundled SessionStart hook attempts this automatically.

## Pick the scan root first

`baseplain` needs a directory. Don't assume `./src`:

```bash
ls -d src/ app/ backend/src/ packages/*/src 2>/dev/null
```

Use whatever exists (`.` for the whole repo). For JS projects add `-e .js .jsx`.

## Command cheat-sheet

Match the question to the command — never reach for Grep when one of these fits:

| You want to… | Run |
|---|---|
| See the whole codebase structure | `baseplain <root> --light` |
| Find every use of a symbol / class method | `baseplain <root> --trace "name"` |
| Know what breaks if you change an export | `baseplain <root> --impact "name" --from "file.ts"` |
| Understand a function before editing it | `baseplain <root> --call-graph "fn" --file "file.ts" --call-depth 3` |
| See what a function WRITES (DB/state/API) | `baseplain <root> --mutations "fn" --file "file.ts"` |
| Track untrusted input to a sink | `baseplain <root> --data-flow "var" --from-function "fn" --file "file.ts"` |
| Audit for injection / auth gaps | `baseplain <root> --security-audit` |
| Find unused exports | `baseplain <root> --dead-exports` |
| Find files by name / content | `baseplain <root> --filter-filename '["auth"]'` / `--filter-content '["prisma"]'` |
| Confirm a refactor is still reachable | `baseplain <root> --verify-flow '["fn1","fn2"]' --from-function "fn" --file "file.ts"` |

Add `--json` to any command for machine-readable output. `--light` skips the dependency
graph (fastest). Every line number returned is exact.

## Resolution notes (so you trust the output)

- `--trace` / `--impact` resolve plain exported functions **and** class methods called
  via an instance (e.g. `redisClient.setCrawlSession()`), with confidence tiers
  (`confirmed` / `likely` / `unverified`). A receiver that resolves to the wrong class
  is excluded — no false positives.
- `--call-graph` follows imports, `this.method()`, registry dispatch, promise-chain
  callbacks, and JSX children.
- When a symbol can't be resolved, baseplain says so and suggests the fallback rather
  than returning wrong data — trust the "not found" message.

## Output handling

The full report is always written to `<root>/.baseplain/reports/<feature>-<symbol>.txt`
(path printed at the end). stdout is a bounded, verdict-first digest. If you see
`… [N more lines omitted — full report: <path>]`, **read that file** — do not re-run the
command, and never pipe baseplain through `head`/`tail`.

## Per-project tuning

For accurate security/mutation/data-flow analysis on a specific project, run
`/baseplain-init` once — it generates `.baseplain/stack.json` describing that project's
ORM, framework, and validation patterns, eliminating generic-default false positives.

## Rules

- **Investigate with baseplain before Grep/Read.** It's faster and exact.
- **Run `--impact` before editing any exported function.** It shows every call site.
- **Run `--verify-flow` after a multi-step refactor** to confirm reachability.
- **Never** `head`/`tail` baseplain output — the full report is on disk.
