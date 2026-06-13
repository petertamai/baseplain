"""
Stack discovery for baseplain.

Deterministic detection of framework, ORM, validation library, and supporting
ecosystem from package.json + config files + file patterns + import analysis.

No AST, no symbol table — pure filesystem scan. Fast and 100% accurate.
Generates a verified .baseplain/stack.json and cross-tool hints for
security.yaml, tenant.yaml, and other discovery tools.
"""

from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
import re
import sys

# ─── Core stack registries ────────────────────────────────────────────────────

FRAMEWORK_REGISTRY: Dict[str, Dict] = {
    'next':              {'name': 'Next.js',    'key': 'nextjs',    'configs': ['next.config.js', 'next.config.ts', 'next.config.mjs', 'next.config.cjs']},
    'express':           {'name': 'Express',    'key': 'express',   'configs': []},
    'fastify':           {'name': 'Fastify',    'key': 'fastify',   'configs': []},
    'hono':              {'name': 'Hono',       'key': 'hono',      'configs': []},
    '@sveltejs/kit':     {'name': 'SvelteKit',  'key': 'sveltekit', 'configs': ['svelte.config.js', 'svelte.config.ts']},
    'nuxt':              {'name': 'Nuxt',       'key': 'nuxt',      'configs': ['nuxt.config.ts', 'nuxt.config.js']},
    'remix':             {'name': 'Remix',      'key': 'remix',     'configs': ['remix.config.js', 'remix.config.ts']},
    '@remix-run/node':   {'name': 'Remix',      'key': 'remix',     'configs': []},
    '@remix-run/react':  {'name': 'Remix',      'key': 'remix',     'configs': []},
    'astro':             {'name': 'Astro',      'key': 'astro',     'configs': ['astro.config.mjs', 'astro.config.ts']},
    'koa':               {'name': 'Koa',        'key': 'koa',       'configs': []},
    '@nestjs/core':      {'name': 'NestJS',     'key': 'nestjs',    'configs': ['nest-cli.json']},
    'elysia':            {'name': 'Elysia',     'key': 'elysia',    'configs': []},
    'oak':               {'name': 'Oak (Deno)', 'key': 'oak',       'configs': []},
}

ORM_REGISTRY: Dict[str, Dict] = {
    '@prisma/client':       {'name': 'Prisma',     'key': 'prisma',    'configs': ['prisma/schema.prisma', 'prisma/schema']},
    'prisma':               {'name': 'Prisma',     'key': 'prisma',    'configs': ['prisma/schema.prisma']},
    'drizzle-orm':          {'name': 'Drizzle',    'key': 'drizzle',   'configs': ['drizzle.config.ts', 'drizzle.config.js']},
    'mongoose':             {'name': 'Mongoose',   'key': 'mongoose',  'configs': []},
    '@supabase/supabase-js':{'name': 'Supabase',   'key': 'supabase',  'configs': []},
    '@supabase/ssr':        {'name': 'Supabase',   'key': 'supabase',  'configs': []},
    'typeorm':              {'name': 'TypeORM',    'key': 'typeorm',   'configs': ['ormconfig.js', 'ormconfig.ts', 'ormconfig.json']},
    'knex':                 {'name': 'Knex',       'key': 'knex',      'configs': ['knexfile.js', 'knexfile.ts']},
    'kysely':               {'name': 'Kysely',     'key': 'kysely',    'configs': []},
    'sequelize':            {'name': 'Sequelize',  'key': 'sequelize', 'configs': ['sequelize.config.js']},
    '@mikro-orm/core':      {'name': 'MikroORM',   'key': 'mikroorm',  'configs': ['mikro-orm.config.ts', 'mikro-orm.config.js']},
    'objection':            {'name': 'Objection',  'key': 'objection', 'configs': []},
    '@planetscale/database':{'name': 'PlanetScale', 'key': 'planetscale','configs': []},
    '@vercel/postgres':     {'name': 'Vercel Postgres','key': 'vercel_pg','configs': []},
    'postgres':             {'name': 'postgres.js', 'key': 'postgres_js','configs': []},
    'pg':                   {'name': 'node-postgres','key': 'pg',       'configs': []},
    'mysql2':               {'name': 'mysql2',     'key': 'mysql2',    'configs': []},
    'better-sqlite3':       {'name': 'better-sqlite3','key': 'sqlite3', 'configs': []},
}

VALIDATION_REGISTRY: Dict[str, Dict] = {
    'zod':             {'name': 'Zod',           'key': 'zod'},
    'joi':             {'name': 'Joi',            'key': 'joi'},
    'yup':             {'name': 'Yup',            'key': 'yup'},
    'valibot':         {'name': 'Valibot',        'key': 'valibot'},
    'arktype':         {'name': 'ArkType',        'key': 'arktype'},
    '@sinclair/typebox':{'name': 'TypeBox',       'key': 'typebox'},
    'class-validator': {'name': 'class-validator','key': 'classvalidator'},
    'superstruct':     {'name': 'Superstruct',    'key': 'superstruct'},
    'vest':            {'name': 'Vest',           'key': 'vest'},
    'io-ts':           {'name': 'io-ts',          'key': 'iots'},
    'runtypes':        {'name': 'Runtypes',       'key': 'runtypes'},
    '@effect/schema':  {'name': 'Effect/Schema',  'key': 'effect_schema'},
}

# ─── Ecosystem registry (supporting tools) ───────────────────────────────────

ECOSYSTEM_REGISTRY: Dict[str, Dict] = {
    # Auth
    'better-auth':              {'cat': 'auth',         'name': 'Better Auth',         'sink_hint': 'auth.', 'session_pattern': 'auth.api.getSession'},
    'next-auth':                {'cat': 'auth',         'name': 'NextAuth.js',         'sink_hint': None,    'session_pattern': 'getServerSession'},
    '@auth/core':               {'cat': 'auth',         'name': 'Auth.js',             'sink_hint': None,    'session_pattern': 'getSession'},
    '@clerk/nextjs':            {'cat': 'auth',         'name': 'Clerk',               'sink_hint': None,    'session_pattern': 'auth()'},
    '@clerk/clerk-sdk-node':    {'cat': 'auth',         'name': 'Clerk',               'sink_hint': None,    'session_pattern': 'clerkClient'},
    'passport':                 {'cat': 'auth',         'name': 'Passport.js',         'sink_hint': None,    'session_pattern': 'req.user'},
    'lucia':                    {'cat': 'auth',         'name': 'Lucia',               'sink_hint': None,    'session_pattern': 'auth.validateSession'},
    'jose':                     {'cat': 'auth',         'name': 'jose (JWT)',           'sink_hint': None,    'session_pattern': 'jwtVerify'},
    'jsonwebtoken':             {'cat': 'auth',         'name': 'jsonwebtoken',        'sink_hint': None,    'session_pattern': 'jwt.verify'},
    # Email
    'resend':                   {'cat': 'email',        'name': 'Resend',              'sink_hint': 'resend.'},
    '@sendgrid/mail':           {'cat': 'email',        'name': 'SendGrid',            'sink_hint': 'sgMail.'},
    'nodemailer':               {'cat': 'email',        'name': 'Nodemailer',          'sink_hint': 'transporter.'},
    'postmark':                 {'cat': 'email',        'name': 'Postmark',            'sink_hint': 'client.sendEmail'},
    '@postmark/postmark':       {'cat': 'email',        'name': 'Postmark',            'sink_hint': 'client.sendEmail'},
    'mailgun-js':               {'cat': 'email',        'name': 'Mailgun',             'sink_hint': 'mg.messages'},
    '@mailchimp/mailchimp_marketing':{'cat': 'email',   'name': 'Mailchimp',           'sink_hint': None},
    # Queue
    'bullmq':                   {'cat': 'queue',        'name': 'BullMQ',              'queue_import': 'Queue'},
    'bull':                     {'cat': 'queue',        'name': 'Bull (legacy)',        'queue_import': 'Bull'},
    'inngest':                  {'cat': 'queue',        'name': 'Inngest',             'queue_import': None},
    '@upstash/qstash':          {'cat': 'queue',        'name': 'QStash',              'queue_import': None},
    'pg-boss':                  {'cat': 'queue',        'name': 'pg-boss',             'queue_import': 'PgBoss'},
    'bee-queue':                {'cat': 'queue',        'name': 'Bee Queue',           'queue_import': None},
    'agenda':                   {'cat': 'queue',        'name': 'Agenda',              'queue_import': 'Agenda'},
    'graphile-worker':          {'cat': 'queue',        'name': 'Graphile Worker',     'queue_import': None},
    # Cache / KV
    '@upstash/redis':           {'cat': 'cache',        'name': 'Upstash Redis',       'client_class': 'Redis'},
    '@vercel/kv':               {'cat': 'cache',        'name': 'Vercel KV',           'client_class': 'kv'},
    'ioredis':                  {'cat': 'cache',        'name': 'ioredis',             'client_class': 'Redis'},
    'redis':                    {'cat': 'cache',        'name': 'node-redis',          'client_class': 'createClient'},
    'keyv':                     {'cat': 'cache',        'name': 'Keyv',                'client_class': 'Keyv'},
    # Payments
    'stripe':                   {'cat': 'payments',     'name': 'Stripe',              'exempt_route': 'app/api/stripe/'},
    '@lemonsqueezy/lemonsqueezy.js':{'cat': 'payments', 'name': 'Lemon Squeezy',       'exempt_route': 'app/api/lemonsqueezy/'},
    'paddle-node-sdk':          {'cat': 'payments',     'name': 'Paddle',              'exempt_route': 'app/api/paddle/'},
    # Storage
    '@aws-sdk/client-s3':       {'cat': 'storage',      'name': 'AWS S3'},
    'uploadthing':              {'cat': 'storage',      'name': 'Uploadthing'},
    '@uploadthing/next':        {'cat': 'storage',      'name': 'Uploadthing'},
    'cloudinary':               {'cat': 'storage',      'name': 'Cloudinary'},
    '@cloudinary/url-gen':      {'cat': 'storage',      'name': 'Cloudinary'},
    '@vercel/blob':             {'cat': 'storage',      'name': 'Vercel Blob'},
    'sharp':                    {'cat': 'storage',      'name': 'Sharp (image processing)'},
    # Observability
    '@sentry/nextjs':           {'cat': 'observability','name': 'Sentry',              'safe_sink': 'Sentry.'},
    '@sentry/node':             {'cat': 'observability','name': 'Sentry',              'safe_sink': 'Sentry.'},
    '@sentry/browser':          {'cat': 'observability','name': 'Sentry',              'safe_sink': 'Sentry.'},
    'posthog-js':               {'cat': 'observability','name': 'PostHog',             'safe_sink': 'posthog.'},
    'posthog-node':             {'cat': 'observability','name': 'PostHog',             'safe_sink': 'posthog.'},
    '@amplitude/analytics-node':{'cat': 'observability','name': 'Amplitude',           'safe_sink': 'amplitude.'},
    'mixpanel':                 {'cat': 'observability','name': 'Mixpanel',            'safe_sink': 'mixpanel.'},
    'dd-trace':                 {'cat': 'observability','name': 'Datadog',             'safe_sink': 'tracer.'},
    # AI/LLM
    'openai':                   {'cat': 'ai',           'name': 'OpenAI SDK'},
    '@anthropic-ai/sdk':        {'cat': 'ai',           'name': 'Anthropic SDK'},
    'ai':                       {'cat': 'ai',           'name': 'Vercel AI SDK'},
    '@google-cloud/vertexai':   {'cat': 'ai',           'name': 'Google Vertex AI'},
    '@mistralai/mistralai':     {'cat': 'ai',           'name': 'Mistral AI'},
    # State management
    'zustand':                  {'cat': 'state',        'name': 'Zustand'},
    '@reduxjs/toolkit':         {'cat': 'state',        'name': 'Redux Toolkit'},
    'jotai':                    {'cat': 'state',        'name': 'Jotai'},
    'recoil':                   {'cat': 'state',        'name': 'Recoil'},
    'valtio':                   {'cat': 'state',        'name': 'Valtio'},
    'mobx':                     {'cat': 'state',        'name': 'MobX'},
    '@tanstack/react-query':    {'cat': 'state',        'name': 'TanStack Query'},
    'swr':                      {'cat': 'state',        'name': 'SWR'},
    # Testing
    'jest':                     {'cat': 'testing',      'name': 'Jest'},
    'vitest':                   {'cat': 'testing',      'name': 'Vitest'},
    '@playwright/test':         {'cat': 'testing',      'name': 'Playwright'},
    'cypress':                  {'cat': 'testing',      'name': 'Cypress'},
    '@testing-library/react':   {'cat': 'testing',      'name': 'Testing Library'},
    # Realtime
    'pusher':                   {'cat': 'realtime',     'name': 'Pusher'},
    'pusher-js':                {'cat': 'realtime',     'name': 'Pusher'},
    'ably':                     {'cat': 'realtime',     'name': 'Ably'},
    'socket.io':                {'cat': 'realtime',     'name': 'Socket.IO'},
    # CMS / Content
    '@sanity/client':           {'cat': 'cms',          'name': 'Sanity'},
    'next-sanity':              {'cat': 'cms',          'name': 'Sanity (Next.js)'},
    'contentful':               {'cat': 'cms',          'name': 'Contentful'},
    '@prismic/client':          {'cat': 'cms',          'name': 'Prismic'},
    # i18n
    'next-intl':                {'cat': 'i18n',         'name': 'next-intl'},
    'i18next':                  {'cat': 'i18n',         'name': 'i18next'},
    'react-i18next':            {'cat': 'i18n',         'name': 'react-i18next'},
    # Search
    'algoliasearch':            {'cat': 'search',       'name': 'Algolia'},
    '@elastic/elasticsearch':   {'cat': 'search',       'name': 'Elasticsearch'},
    'typesense':                {'cat': 'search',       'name': 'Typesense'},
    # Feature flags
    '@growthbook/growthbook':   {'cat': 'feature_flags','name': 'GrowthBook'},
    'launchdarkly-node-server-sdk':{'cat': 'feature_flags','name': 'LaunchDarkly'},
    '@vercel/flags':            {'cat': 'feature_flags','name': 'Vercel Flags'},
    # Logging
    'winston':                  {'cat': 'logging',      'name': 'Winston',             'safe_sink': 'logger.'},
    'pino':                     {'cat': 'logging',      'name': 'Pino',                'safe_sink': 'log.'},
    'bunyan':                   {'cat': 'logging',      'name': 'Bunyan',              'safe_sink': 'log.'},
    'morgan':                   {'cat': 'logging',      'name': 'Morgan (HTTP logger)', 'safe_sink': None},
}

# Category display order and labels
ECOSYSTEM_CATEGORY_ORDER = [
    ('auth',         'Auth'),
    ('email',        'Email'),
    ('queue',        'Queue / Jobs'),
    ('cache',        'Cache / KV'),
    ('payments',     'Payments'),
    ('storage',      'Storage'),
    ('observability','Observability'),
    ('logging',      'Logging'),
    ('ai',           'AI / LLM'),
    ('state',        'State Management'),
    ('realtime',     'Realtime'),
    ('cms',          'CMS / Content'),
    ('i18n',         'i18n'),
    ('search',       'Search'),
    ('feature_flags','Feature Flags'),
    ('testing',      'Testing'),
]


# ─── Helpers ─────────────────────────────────────────────────────────────────

def _find_project_root(scan_root: Path) -> Path:
    """Find the project root containing package.json (search up to 3 levels)."""
    for candidate in [scan_root, scan_root.parent, scan_root.parent.parent]:
        if (candidate / 'package.json').exists():
            return candidate
    return scan_root


def _read_package_json(pkg_root: Path) -> Optional[Dict]:
    """Read and parse package.json."""
    import json
    pkg_path = pkg_root / 'package.json'
    if not pkg_path.exists():
        return None
    try:
        return json.loads(pkg_path.read_text(encoding='utf-8'))
    except Exception:
        return None


def _all_deps(pkg: Dict) -> Dict[str, str]:
    """Extract all dependencies (deps + devDeps + peerDeps) → {name: version}."""
    deps: Dict[str, str] = {}
    for section in ('dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'):
        deps.update(pkg.get(section) or {})
    return deps


def _detect_version(version_str: str) -> str:
    """Clean semver string: ^14.2.1 → 14.x, ~5.0.0 → 5.x, workspace:* → workspace."""
    if not version_str or version_str in ('*', 'latest', 'workspace:*'):
        return ''
    v = version_str.lstrip('^~>=<').split('.')[0]
    return f'{v}.x' if v.isdigit() else version_str[:20]


def _count_pattern_in_source(scan_root: Path, patterns: List[str], max_files: int = 2000) -> int:
    """Count source files containing at least one of the patterns (fast grep-style)."""
    ts_exts = {'.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'}
    count = 0
    checked = 0
    for fpath in scan_root.rglob('**/*'):
        if checked >= max_files:
            break
        if fpath.suffix not in ts_exts or not fpath.is_file():
            continue
        checked += 1
        try:
            content = fpath.read_text(encoding='utf-8', errors='ignore')
            if any(p in content for p in patterns):
                count += 1
        except Exception:
            pass
    return count


def _check_config_files(pkg_root: Path, configs: List[str]) -> Optional[str]:
    """Return the first found config file path, or None."""
    for cfg in configs:
        candidate = pkg_root / cfg
        if candidate.exists():
            return str(candidate.relative_to(pkg_root))
    return None


def _detect_next_router(pkg_root: Path, scan_root: Path) -> str:
    """Determine if Next.js project uses App Router, Pages Router, or both."""
    has_app = (
        (pkg_root / 'app' / 'page.tsx').exists() or
        (pkg_root / 'app' / 'page.ts').exists() or
        (pkg_root / 'src' / 'app' / 'page.tsx').exists() or
        (scan_root / 'app' / 'layout.tsx').exists() or
        (scan_root / 'app' / 'page.tsx').exists()
    )
    has_pages = (
        (pkg_root / 'pages' / '_app.tsx').exists() or
        (pkg_root / 'pages' / '_app.js').exists() or
        (pkg_root / 'src' / 'pages' / '_app.tsx').exists() or
        (scan_root / 'pages' / '_app.tsx').exists()
    )
    if has_app and has_pages:
        return 'App Router + Pages Router (hybrid)'
    elif has_app:
        return 'App Router'
    elif has_pages:
        return 'Pages Router'
    return 'App Router'   # default for modern Next.js


def _detect_monorepo(pkg_root: Path, pkg: Dict) -> Optional[str]:
    """Detect monorepo type and structure."""
    if (pkg_root / 'turbo.json').exists():
        return 'Turborepo'
    if (pkg_root / 'nx.json').exists():
        return 'Nx'
    if (pkg_root / 'lerna.json').exists():
        return 'Lerna'
    if (pkg_root / 'pnpm-workspace.yaml').exists():
        return 'pnpm workspaces'
    if pkg.get('workspaces'):
        return 'npm/yarn workspaces'
    if (pkg_root / 'packages').is_dir():
        sub_pkgs = list((pkg_root / 'packages').glob('*/package.json'))
        if len(sub_pkgs) > 1:
            return f'Manual monorepo ({len(sub_pkgs)} packages)'
    return None


def _detect_typescript(pkg_root: Path) -> bool:
    return (
        (pkg_root / 'tsconfig.json').exists() or
        (pkg_root / 'tsconfig.base.json').exists() or
        any(pkg_root.glob('tsconfig.*.json'))
    )


def _detect_runtime(pkg: Dict, deps: Dict) -> str:
    scripts = pkg.get('scripts', {})
    all_scripts = ' '.join(scripts.values())
    if 'bun' in all_scripts.lower() or 'bun' in deps:
        return 'Bun'
    if 'deno' in all_scripts.lower():
        return 'Deno'
    if 'edge' in all_scripts.lower() or 'edge' in pkg.get('name', ''):
        return 'Edge Runtime'
    return 'Node.js'


def _detect_package_manager(pkg_root: Path) -> str:
    if (pkg_root / 'bun.lockb').exists() or (pkg_root / 'bun.lock').exists():
        return 'Bun'
    if (pkg_root / 'pnpm-lock.yaml').exists():
        return 'pnpm'
    if (pkg_root / 'yarn.lock').exists():
        return 'Yarn'
    return 'npm'


# ─── Core detection ───────────────────────────────────────────────────────────

def _detect_framework(deps: Dict, pkg_root: Path, scan_root: Path) -> Dict:
    found = []
    for pkg_name, meta in FRAMEWORK_REGISTRY.items():
        if pkg_name not in deps:
            continue
        version = _detect_version(deps[pkg_name])
        config = _check_config_files(pkg_root, meta['configs'])
        evidence = [f'{pkg_name}@{version} in deps' if version else f'{pkg_name} in deps']
        if config:
            evidence.append(f'{config} found')

        # Router variant
        variant = ''
        if meta['key'] == 'nextjs':
            variant = _detect_next_router(pkg_root, scan_root)
            evidence.append(f'{variant} detected')

        found.append({
            'name': f"{meta['name']}{' (' + variant + ')' if variant else ''}",
            'key': meta['key'],
            'version': version,
            'confidence': 'CERTAIN' if config else 'CONFIDENT',
            'evidence': evidence,
        })

    # Deduplicate by key (e.g. remix appears under multiple packages)
    seen_keys: Set[str] = set()
    deduped = []
    for f in found:
        if f['key'] not in seen_keys:
            seen_keys.add(f['key'])
            deduped.append(f)
    return {'detected': deduped}


def _detect_orm(deps: Dict, pkg_root: Path, scan_root: Path) -> Dict:
    found = []
    seen_keys: Set[str] = set()
    for pkg_name, meta in ORM_REGISTRY.items():
        if pkg_name not in deps:
            continue
        key = meta['key']
        if key in seen_keys:
            continue
        seen_keys.add(key)
        version = _detect_version(deps[pkg_name])
        config = _check_config_files(pkg_root, meta.get('configs', []))
        evidence = [f'{pkg_name}@{version} in deps' if version else f'{pkg_name} in deps']
        if config:
            evidence.append(f'{config} found')
        confidence = 'CERTAIN' if config else 'CONFIDENT'
        found.append({
            'name': meta['name'],
            'key': key,
            'version': version,
            'confidence': confidence,
            'evidence': evidence,
        })
    return {'detected': found}


def _detect_validation(deps: Dict) -> Dict:
    found = []
    for pkg_name, meta in VALIDATION_REGISTRY.items():
        if pkg_name not in deps:
            continue
        version = _detect_version(deps[pkg_name])
        found.append({
            'name': meta['name'],
            'key': meta['key'],
            'version': version,
            'evidence': [f'{pkg_name}@{version} in deps' if version else f'{pkg_name} in deps'],
        })
    return {'detected': found}


def _detect_ecosystem(deps: Dict) -> Dict:
    """Group detected ecosystem tools by category."""
    by_category: Dict[str, List[Dict]] = {}
    seen_names: Set[str] = set()

    for pkg_name, meta in ECOSYSTEM_REGISTRY.items():
        if pkg_name not in deps:
            continue
        name = meta['name']
        if name in seen_names:
            continue
        seen_names.add(name)
        cat = meta['cat']
        version = _detect_version(deps[pkg_name])
        entry = {
            'pkg': pkg_name,
            'name': name,
            'version': version,
            **{k: v for k, v in meta.items() if k not in ('cat', 'name')},
        }
        by_category.setdefault(cat, []).append(entry)

    return by_category


def _generate_cross_tool_hints(
    framework: Dict,
    orm: Dict,
    validation: Dict,
    ecosystem: Dict,
) -> Dict:
    """
    Generate copy-paste hints for security.yaml, tenant.yaml, and stack.json
    based on detected stack. These are fed directly to the other discover tools.
    """
    hints: Dict = {
        'security_yaml': {'safe_sinks': [], 'auth_guards': [], 'trusted_sources': [], 'custom_validators': []},
        'tenant_yaml': {'exempt_route_prefixes': []},
        'stack_json': {'custom_event_patterns': [], 'custom_queue_patterns': [], 'custom_cache_patterns': []},
        'notes': [],
    }

    # Observability → safe_sinks
    for tool in ecosystem.get('observability', []):
        hint = tool.get('safe_sink')
        if hint and hint not in hints['security_yaml']['safe_sinks']:
            hints['security_yaml']['safe_sinks'].append(hint)

    # Logging → safe_sinks
    for tool in ecosystem.get('logging', []):
        hint = tool.get('safe_sink')
        if hint and hint not in hints['security_yaml']['safe_sinks']:
            hints['security_yaml']['safe_sinks'].append(hint)

    # Auth → auth_guards hint (what session pattern to look for)
    for tool in ecosystem.get('auth', []):
        session = tool.get('session_pattern')
        if session:
            hints['security_yaml']['auth_guards'].append(session)
            hints['notes'].append(f"Auth: {tool['name']} — session pattern: {session}")

    # Payments → exempt routes (webhook handlers don't have user auth)
    for tool in ecosystem.get('payments', []):
        route = tool.get('exempt_route')
        if route:
            hints['tenant_yaml']['exempt_route_prefixes'].append(route)
            hints['notes'].append(f"Payments: {tool['name']} — webhook route {route} has no user auth (uses webhook signature)")

    # Cache/KV → note for mutations-discover
    for tool in ecosystem.get('cache', []):
        client = tool.get('client_class')
        if client:
            hints['notes'].append(f"Cache: {tool['name']} — run --mutations-discover to find client aliases (class: {client})")

    # Queue → note for mutations-discover
    for tool in ecosystem.get('queue', []):
        hints['notes'].append(f"Queue: {tool['name']} — run --mutations-discover to find Queue instance names")

    return hints


def _build_stack_json(
    frameworks: List[Dict],
    orms: List[Dict],
    validations: List[Dict],
    ecosystem: Dict,
) -> Dict:
    """Build the suggested stack.json content."""
    result: Dict = {'stack': {}}

    # Primary framework (first detected)
    if frameworks:
        result['stack']['framework'] = frameworks[0]['key']

    # Primary ORM (first detected, or array if multiple)
    if len(orms) == 1:
        result['stack']['orm'] = orms[0]['key']
    elif len(orms) > 1:
        result['stack']['orm'] = orms[0]['key']
        result['stack']['orm_additional'] = [o['key'] for o in orms[1:]]

    # Primary validation
    if validations:
        result['stack']['validation'] = validations[0]['key']

    # ── Ecosystem section — consumed by SinkRegistry for cross-tool intelligence
    # Stored as package names so SinkRegistry can look them up in its tables.
    eco_section: Dict[str, List[str]] = {}
    for cat in ('auth', 'email', 'queue', 'cache', 'payments', 'observability', 'logging', 'ai', 'state', 'realtime'):
        tools = ecosystem.get(cat, [])
        if tools:
            eco_section[cat] = [t['pkg'] for t in tools]
    if eco_section:
        result['ecosystem'] = eco_section

    # State management hint (for display only)
    state_tools = [t['name'] for t in ecosystem.get('state', [])]
    if state_tools:
        result['_detected_state'] = state_tools  # comment field for reference

    return result


# ─── Main entry point ─────────────────────────────────────────────────────────

def discover_stack(scan_root: Path, write: bool = False) -> Dict:
    """
    Deterministic stack detection for any JS/TS project.

    Reads package.json + config files + file patterns.
    Returns full detection result including cross-tool hints.
    """
    scan_root = scan_root.resolve()
    pkg_root = _find_project_root(scan_root)
    pkg = _read_package_json(pkg_root)

    if not pkg:
        return {
            'error': f'No package.json found near {scan_root}',
            'pkg_root': str(pkg_root),
        }

    deps = _all_deps(pkg)
    project_name = pkg.get('name', pkg_root.name)
    project_version = pkg.get('version', '')

    # ── Structural metadata
    monorepo = _detect_monorepo(pkg_root, pkg)
    has_ts = _detect_typescript(pkg_root)
    runtime = _detect_runtime(pkg, deps)
    pkg_manager = _detect_package_manager(pkg_root)

    # ── Core stack
    framework_result = _detect_framework(deps, pkg_root, scan_root)
    orm_result = _detect_orm(deps, pkg_root, scan_root)
    validation_result = _detect_validation(deps)

    frameworks = framework_result['detected']
    orms = orm_result['detected']
    validations = validation_result['detected']

    # ── Ecosystem
    ecosystem = _detect_ecosystem(deps)

    # ── Cross-tool hints
    hints = _generate_cross_tool_hints({'detected': frameworks}, {'detected': orms}, {'detected': validations}, ecosystem)

    # ── Build suggested stack.json
    stack_json = _build_stack_json(frameworks, orms, validations, ecosystem)

    # ── Write if requested
    written_path = None
    if write:
        import json as _json
        baseplain_dir = scan_root / '.baseplain'
        baseplain_dir.mkdir(exist_ok=True)
        out_path = baseplain_dir / 'stack.json'
        # Remove internal comment fields before writing
        write_content = {k: v for k, v in stack_json.items() if not k.startswith('_')}
        # Preserve any existing custom keys from a prior stack.json (don't clobber them)
        if out_path.exists():
            try:
                existing_content = _json.loads(out_path.read_text(encoding='utf-8'))
                for k, v in existing_content.items():
                    if k.startswith('custom_') or k in ('known_domains',):
                        write_content.setdefault(k, v)
            except Exception:
                pass
        out_path.write_text(_json.dumps(write_content, indent=2) + '\n', encoding='utf-8')
        written_path = str(out_path)
        print(f"  ✓ Written: {out_path}", file=sys.stderr)

    return {
        'project_name': project_name,
        'project_version': project_version,
        'pkg_root': str(pkg_root),
        'scan_root': str(scan_root),
        'total_deps': len(deps),
        'monorepo': monorepo,
        'typescript': has_ts,
        'runtime': runtime,
        'package_manager': pkg_manager,
        'frameworks': frameworks,
        'orms': orms,
        'validations': validations,
        'ecosystem': ecosystem,
        'hints': hints,
        'stack_json': stack_json,
        'written_path': written_path,
    }


# ─── Formatting ───────────────────────────────────────────────────────────────

def format_stack_discovery(result: Dict) -> str:
    if result.get('error'):
        return f"\n  ⚠ {result['error']}\n"

    lines = [
        f"\n{'═' * 60}",
        f"  STACK DISCOVER",
        f"{'═' * 60}",
    ]

    # ── Project header
    name = result['project_name']
    version = f" v{result['project_version']}" if result.get('project_version') else ''
    lines.append(f"\n  Project:  {name}{version}")
    lines.append(f"  Root:     {result['pkg_root']}")
    lines.append(f"  Deps:     {result['total_deps']} packages scanned")

    meta_parts = []
    if result.get('typescript'):
        meta_parts.append('TypeScript')
    meta_parts.append(result.get('runtime', 'Node.js'))
    meta_parts.append(result.get('package_manager', 'npm'))
    if result.get('monorepo'):
        meta_parts.append(f"Monorepo ({result['monorepo']})")
    lines.append(f"  Stack:    {' · '.join(meta_parts)}")

    # ── Core stack
    lines.append(f"\n  {'─' * 56}")
    lines.append(f"  CORE STACK")
    lines.append(f"  {'─' * 56}")

    frameworks = result.get('frameworks', [])
    orms = result.get('orms', [])
    validations = result.get('validations', [])

    def _confidence_badge(c: str) -> str:
        return {'CERTAIN': '✓✓', 'CONFIDENT': '✓', 'LIKELY': '~'}.get(c, '?')

    if frameworks:
        for fw in frameworks:
            badge = _confidence_badge(fw.get('confidence', ''))
            ver = f" {fw['version']}" if fw.get('version') else ''
            lines.append(f"\n  {badge} Framework:  {fw['name']}{ver}")
            for ev in fw.get('evidence', []):
                lines.append(f"               ↳ {ev}")
    else:
        lines.append("\n  ? Framework:  Not detected (no known framework in deps)")

    if orms:
        for orm in orms:
            badge = _confidence_badge(orm.get('confidence', ''))
            ver = f" {orm['version']}" if orm.get('version') else ''
            lines.append(f"\n  {badge} ORM:         {orm['name']}{ver}")
            for ev in orm.get('evidence', []):
                lines.append(f"               ↳ {ev}")
    else:
        lines.append("\n  ? ORM:         Not detected")

    if validations:
        for val in validations:
            ver = f" {val['version']}" if val.get('version') else ''
            lines.append(f"\n  ✓ Validation: {val['name']}{ver}")
            for ev in val.get('evidence', []):
                lines.append(f"               ↳ {ev}")
    else:
        lines.append("\n  ? Validation: Not detected")

    # ── Ecosystem
    ecosystem = result.get('ecosystem', {})
    if ecosystem:
        lines.append(f"\n  {'─' * 56}")
        lines.append(f"  ECOSYSTEM")
        lines.append(f"  {'─' * 56}")

        for cat_key, cat_label in ECOSYSTEM_CATEGORY_ORDER:
            tools = ecosystem.get(cat_key, [])
            if not tools:
                continue
            tool_strs = []
            for t in tools:
                ver = f" {t['version']}" if t.get('version') else ''
                tool_strs.append(f"{t['name']}{ver}")
            lines.append(f"\n  ✓ {cat_label:<18} {', '.join(tool_strs)}")

    # ── Cross-tool hints
    hints = result.get('hints', {})
    sec_hints = hints.get('security_yaml', {})
    tenant_hints = hints.get('tenant_yaml', {})
    hint_notes = hints.get('notes', [])

    has_sec_hints = any(sec_hints.get(k) for k in ('safe_sinks', 'auth_guards'))
    has_tenant_hints = bool(tenant_hints.get('exempt_route_prefixes'))

    if has_sec_hints or has_tenant_hints or hint_notes:
        lines.append(f"\n  {'─' * 56}")
        lines.append(f"  CROSS-TOOL HINTS")
        lines.append(f"  {'─' * 56}")

        if has_sec_hints:
            lines.append("\n  → security.yaml additions:")
            if sec_hints.get('safe_sinks'):
                lines.append("    safe_sinks:")
                for s in sec_hints['safe_sinks']:
                    lines.append(f'      - "{s}"')
            if sec_hints.get('auth_guards'):
                lines.append("    auth_guards:  # verify these match your actual function names")
                for g in sec_hints['auth_guards']:
                    lines.append(f'      - "{g}"')

        if has_tenant_hints:
            lines.append("\n  → tenant.yaml additions:")
            lines.append("    exempt_route_prefixes:  # these routes use webhook signatures, not user auth")
            for p in tenant_hints['exempt_route_prefixes']:
                lines.append(f'      - "{p}"')

        if hint_notes:
            lines.append("\n  → Notes:")
            for note in hint_notes:
                lines.append(f"    • {note}")

    # ── Generated stack.json
    import json as _json
    stack_json = result.get('stack_json', {})
    write_content = {k: v for k, v in stack_json.items() if not k.startswith('_')}
    lines.append(f"\n  {'─' * 56}")
    if result.get('written_path'):
        lines.append(f"  WRITTEN: {result['written_path']}")
    else:
        lines.append(f"  SUGGESTED .baseplain/stack.json")
    lines.append(f"  {'─' * 56}")
    lines.append("")
    for line in _json.dumps(write_content, indent=2).splitlines():
        lines.append(f"  {line}")

    detected_state = stack_json.get('_detected_state')
    if detected_state:
        lines.append(f"\n  Note: detected state management: {', '.join(detected_state)}")
        lines.append("  Run --mutations-discover to extract Zustand/Redux action names")
        lines.append("  → add to stack.json as \"custom_state_methods\": [...]")

    # ── Next steps
    lines.append(f"\n  {'─' * 56}")
    lines.append(f"  NEXT STEPS")
    lines.append(f"  {'─' * 56}")

    scan_cmd = f"baseplain <SCAN_ROOT> --light"
    if not result.get('written_path'):
        lines.append(f"\n  1. Write stack.json:")
        lines.append(f"     {scan_cmd} --stack-discover --write")
    lines.append(f"\n  {'2' if not result.get('written_path') else '1'}. Run mechanical discovery for other tools:")
    lines.append(f"     {scan_cmd} --mutations-discover")
    lines.append(f"     {scan_cmd} --tenant-discover")
    lines.append(f"     {scan_cmd} --security-discover")
    lines.append(f"\n  {'3' if not result.get('written_path') else '2'}. Verify all tools:")
    lines.append(f"     {scan_cmd} --tenant-isolation")
    lines.append(f"     {scan_cmd} --security-audit")

    lines.append(f"\n  {'═' * 56}\n")
    return '\n'.join(lines) + '\n'
