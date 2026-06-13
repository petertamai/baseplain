"""
Stack-aware sink registry for baseplain.

Loads project-specific stack config from .baseplain/stack.json relative to
scan_root. Falls back to Prisma + Next.js defaults when no config exists.

Each project's scan_root gets its own config — run baseplain on
/project-a/src and /project-b/src and each reads its own .baseplain/stack.json.
"""

from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Set
import json
import sys


# ─── Module-level cache (keyed by scan_root) ───────────────────────────────

_cache: Dict[str, 'SinkRegistry'] = {}


def get_registry(scan_root: Path) -> 'SinkRegistry':
    """Get or create the SinkRegistry for a scan root. Cached."""
    key = str(scan_root)
    if key not in _cache:
        _cache[key] = SinkRegistry(scan_root)
    return _cache[key]


# ─── Ecosystem intelligence tables ──────────────────────────────────────────
# Keyed by npm package name (as stored in stack.json "ecosystem" section).
# SinkRegistry reads these at init time to extend all analysis tools automatically.

# Auth provider → session/user variable patterns that are trusted (not user-controlled)
AUTH_TRUSTED_SOURCES: Dict[str, List[str]] = {
    'better-auth':           ['session.user.id', 'session.user.email', 'session.user.role', 'session.user.name'],
    'next-auth':             ['session.user.id', 'session.user.email', 'session.user.name', 'session.user.role'],
    '@auth/core':            ['session.user.id', 'session.user.email', 'session.user.name'],
    '@clerk/nextjs':         ['userId', 'orgId', 'sessionClaims.sub', 'auth().userId'],
    '@clerk/clerk-sdk-node': ['userId', 'sessionId'],
    'lucia':                 ['session.userId', 'user.id', 'user.username'],
    'passport':              ['req.user.id', 'req.user.email', 'req.user'],
    'jose':                  ['payload.sub', 'payload.userId', 'payload.id', 'payload.email'],
    'jsonwebtoken':          ['decoded.sub', 'decoded.userId', 'decoded.id', 'decoded.email'],
    '@supabase/ssr':         ['session.user.id', 'session.user.email', 'user.id'],
    '@supabase/supabase-js': ['session.user.id', 'session.user.email', 'user.id'],
}

# Auth provider → function names that establish auth context (for security audit + tenant isolation)
AUTH_GUARD_PATTERNS: Dict[str, List[str]] = {
    'better-auth':           ['auth.api.getSession', 'getSession'],
    'next-auth':             ['getServerSession', 'getSession', 'auth'],
    '@auth/core':            ['getSession', 'auth'],
    '@clerk/nextjs':         ['auth', 'currentUser', 'clerkClient'],
    '@clerk/clerk-sdk-node': ['clerkClient.verifyToken', 'requireAuth'],
    'lucia':                 ['auth.validateSession', 'validateRequest'],
    'passport':              ['passport.authenticate', 'req.isAuthenticated'],
    'jose':                  ['jwtVerify', 'compactVerify'],
    'jsonwebtoken':          ['jwt.verify', 'verify'],
}

# Email/notification providers → safe sink call prefixes (intentional external, not data leak)
EMAIL_SAFE_SINKS: Dict[str, List[str]] = {
    'resend':                    ['resend.emails.', 'resend.batch.'],
    '@sendgrid/mail':            ['sgMail.', 'mail.send('],
    'nodemailer':                ['transporter.sendMail', 'transporter.send('],
    'postmark':                  ['client.sendEmail(', 'client.sendEmailWithTemplate('],
    '@postmark/postmark':        ['client.sendEmail(', 'client.sendEmailWithTemplate('],
    'mailgun-js':                ['mg.messages.', 'mailgun.messages.'],
    '@mailchimp/mailchimp_marketing': ['mailchimp.messages.'],
    '@aws-sdk/client-ses':       ['ses.sendEmail(', 'sesClient.send('],
}

# Observability / logging → safe sink prefixes (never security-relevant)
OBSERVABILITY_SAFE_SINKS: Dict[str, List[str]] = {
    '@sentry/nextjs':        ['Sentry.', 'captureException(', 'captureMessage('],
    '@sentry/node':          ['Sentry.', 'captureException(', 'captureMessage('],
    '@sentry/browser':       ['Sentry.', 'captureException('],
    '@sentry/react':         ['Sentry.', 'captureException('],
    'posthog-js':            ['posthog.'],
    'posthog-node':          ['posthog.'],
    '@amplitude/analytics-node': ['amplitude.'],
    'mixpanel':              ['mixpanel.'],
    'dd-trace':              ['tracer.'],
    'datadog-metrics':       ['metrics.'],
    'winston':               ['logger.', 'log.'],
    'pino':                  ['logger.', 'log.'],
    'bunyan':                ['logger.', 'log.'],
    'morgan':                [],
    '@logtail/node':         ['log.', 'logger.'],
    'loglevel':              ['log.'],
}

# Payment providers → webhook route prefixes (no user auth — use signature verification)
PAYMENT_EXEMPT_PREFIXES: Dict[str, List[str]] = {
    'stripe':                          ['app/api/stripe/', 'pages/api/stripe/'],
    '@lemonsqueezy/lemonsqueezy.js':   ['app/api/lemonsqueezy/', 'pages/api/lemonsqueezy/'],
    'paddle-node-sdk':                 ['app/api/paddle/', 'pages/api/paddle/'],
    '@paddle/paddle-node-sdk':         ['app/api/paddle/', 'pages/api/paddle/'],
    'razorpay':                        ['app/api/razorpay/', 'pages/api/razorpay/'],
}

# Queue providers → write method names (beyond BullMQ's built-in detection)
QUEUE_WRITE_METHODS: Dict[str, List[str]] = {
    'bullmq':           ['add', 'addBulk', 'obliterate', 'drain'],
    'bull':             ['add', 'addBulk', 'obliterate'],
    'inngest':          ['send', 'sendMany'],
    '@upstash/qstash':  ['publishJSON', 'publish', 'enqueueJSON'],
    'pg-boss':          ['send', 'sendThrottled', 'sendOnce', 'sendAfter'],
    'bee-queue':        ['save'],
    'agenda':           ['now', 'schedule', 'every', 'create'],
    'graphile-worker':  ['addJob', 'quickAddJob'],
}

# Cache providers → Redis-compatible client class names (for mutations auto-detection)
CACHE_CLIENT_CLASSES: Dict[str, List[str]] = {
    '@upstash/redis':   ['Redis'],
    '@vercel/kv':       ['kv'],
    'ioredis':          ['Redis', 'IORedis'],
    'redis':            ['createClient'],
    'keyv':             ['Keyv'],
    '@redis/client':    ['createClient'],
}

# ─── ORM presets ────────────────────────────────────────────────────────────

ORM_PRESETS = {
    'prisma': {
        'db_chain_markers': ['prisma', 'tx', 'transaction'],
        'db_write_methods': frozenset({
            'create', 'createMany', 'createManyAndReturn',
            'update', 'updateMany',
            'upsert',
            'delete', 'deleteMany',
            '$executeRaw', '$executeRawUnsafe', '$transaction',
        }),
        'db_read_methods': frozenset({
            'findUnique', 'findUniqueOrThrow', 'findFirst', 'findFirstOrThrow',
            'findMany', 'count', 'aggregate', 'groupBy',
            '$queryRaw', '$queryRawUnsafe',
        }),
        'db_text_markers': ['prisma.'],
    },
    'supabase': {
        'db_chain_markers': ['supabase'],
        'db_write_methods': frozenset({
            'insert', 'update', 'delete', 'upsert',
        }),
        'db_read_methods': frozenset({
            'select', 'single', 'maybeSingle',
        }),
        'db_text_markers': ['supabase.from(', 'supabase.storage.'],
        'external_text_markers': ['supabase.storage.upload', 'supabase.storage.from('],
    },
    'drizzle': {
        'db_chain_markers': ['db'],
        'db_write_methods': frozenset({
            'insert', 'update', 'delete',
        }),
        'db_read_methods': frozenset({
            'select', 'selectDistinct',
        }),
        'db_text_markers': ['db.insert(', 'db.update(', 'db.delete('],
    },
    'mongoose': {
        'db_chain_markers': [],
        'db_write_methods': frozenset({
            'save', 'create', 'insertMany',
            'updateOne', 'updateMany',
            'deleteOne', 'deleteMany',
            'findOneAndUpdate', 'findOneAndDelete', 'findOneAndReplace',
            'replaceOne',
        }),
        'db_read_methods': frozenset({
            'find', 'findOne', 'findById',
            'countDocuments', 'estimatedDocumentCount', 'aggregate',
        }),
        'db_text_markers': ['.save(', '.create(', '.insertMany('],
    },
    'typeorm': {
        'db_chain_markers': ['repository', 'manager', 'connection'],
        'db_write_methods': frozenset({
            'save', 'insert', 'update', 'delete', 'remove',
            'softDelete', 'softRemove', 'restore',
        }),
        'db_read_methods': frozenset({
            'find', 'findOne', 'findOneBy', 'findBy', 'count', 'findAndCount',
        }),
        'db_text_markers': ['repository.', 'manager.'],
    },
    'knex': {
        'db_chain_markers': ['knex', 'db'],
        'db_write_methods': frozenset({
            'insert', 'update', 'delete', 'del', 'truncate',
        }),
        'db_read_methods': frozenset({
            'select', 'first', 'count', 'sum', 'avg', 'min', 'max',
        }),
        'db_text_markers': ['knex(', 'db(', '.raw('],
    },
    'kysely': {
        'db_chain_markers': ['db'],
        'db_write_methods': frozenset({
            'insertInto', 'updateTable', 'deleteFrom',
        }),
        'db_read_methods': frozenset({
            'selectFrom', 'selectNoFrom',
        }),
        'db_text_markers': ['db.insertInto(', 'db.updateTable(', 'db.deleteFrom('],
    },
}


# ─── Framework presets ──────────────────────────────────────────────────────

FRAMEWORK_PRESETS = {
    'nextjs': {
        'entry_files': frozenset({
            'page.tsx', 'page.ts', 'page.jsx', 'page.js',
            'layout.tsx', 'layout.ts', 'layout.jsx', 'layout.js',
            'route.tsx', 'route.ts', 'route.jsx', 'route.js',
            'loading.tsx', 'loading.ts',
            'error.tsx', 'error.ts',
            'not-found.tsx', 'not-found.ts',
            'template.tsx', 'template.ts',
            'default.tsx', 'default.ts',
            'middleware.ts', 'middleware.js',
            'global-error.tsx', 'global-error.ts',
            'instrumentation.ts',
            'opengraph-image.tsx', 'twitter-image.tsx',
            'sitemap.ts', 'sitemap.xml.ts',
            'robots.ts', 'robots.txt.ts',
            'manifest.ts',
        }),
        'consumed_exports': frozenset({
            'default', 'metadata', 'generateMetadata', 'generateStaticParams',
            'revalidate', 'dynamic', 'dynamicParams', 'fetchCache',
            'runtime', 'preferredRegion', 'maxDuration',
            'GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS',
            'generateImageMetadata', 'generateSitemaps',
        }),
        'noise_functions': frozenset({
            'notFound', 'redirect', 'permanentRedirect', 'revalidatePath',
            'revalidateTag', 'cookies', 'headers', 'NextResponse',
            'useRouter', 'usePathname', 'useSearchParams', 'useParams',
            'useSelectedLayoutSegment', 'useSelectedLayoutSegments',
            'generateMetadata', 'generateStaticParams',
        }),
        'cache_mutations': frozenset({'revalidatePath', 'revalidateTag'}),
        'route_file_markers': ['route.ts', 'route.tsx'],
        'handler_names': ['POST', 'PUT', 'DELETE', 'PATCH'],
        'input_patterns': [
            {'text': 'request.json()', 'var': 'body', 'type': 'api_body'},
            {'text': 'req.json()', 'var': 'body', 'type': 'api_body'},
            {'text': 'request.formData()', 'var': 'formData', 'type': 'form_data'},
        ],
    },
    'express': {
        'entry_files': frozenset(),
        'consumed_exports': frozenset({'default'}),
        'noise_functions': frozenset(),
        'cache_mutations': frozenset(),
        'route_file_markers': [
            '.controller.', '.route.', '.router.',   # filename: auth.controller.js
            'controllers/', 'routes/', 'routers/',    # directory: controllers/auth.ts
        ],
        'handler_names': [],  # Express uses app.post(), not named exports
        'input_patterns': [
            {'text': 'req.body', 'var': 'body', 'type': 'api_body'},
            {'text': 'req.files', 'var': 'files', 'type': 'form_data'},
            {'text': 'req.file', 'var': 'file', 'type': 'form_data'},
            {'text': 'request.json()', 'var': 'body', 'type': 'api_body'},
        ],
    },
    'fastify': {
        'entry_files': frozenset(),
        'consumed_exports': frozenset({'default'}),
        'noise_functions': frozenset(),
        'cache_mutations': frozenset(),
        'route_file_markers': ['.route.', '.controller.'],
        'handler_names': [],
        'input_patterns': [
            {'text': 'request.body', 'var': 'body', 'type': 'api_body'},
        ],
    },
    'hono': {
        'entry_files': frozenset(),
        'consumed_exports': frozenset({'default'}),
        'noise_functions': frozenset(),
        'cache_mutations': frozenset(),
        'route_file_markers': ['.route.', '.controller.'],
        'handler_names': [],
        'input_patterns': [
            {'text': 'c.req.json()', 'var': 'body', 'type': 'api_body'},
            {'text': 'c.req.parseBody()', 'var': 'body', 'type': 'form_data'},
        ],
    },
    'sveltekit': {
        'entry_files': frozenset({
            '+page.svelte', '+page.ts', '+page.server.ts',
            '+layout.svelte', '+layout.ts', '+layout.server.ts',
            '+server.ts', '+error.svelte',
        }),
        'consumed_exports': frozenset({
            'default', 'load', 'actions', 'GET', 'POST', 'PUT', 'DELETE', 'PATCH',
            'prerender', 'ssr', 'csr',
        }),
        'noise_functions': frozenset({'error', 'redirect', 'fail'}),
        'cache_mutations': frozenset(),
        'route_file_markers': ['+server.ts'],
        'handler_names': ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'],
        'input_patterns': [
            {'text': 'request.json()', 'var': 'body', 'type': 'api_body'},
            {'text': 'request.formData()', 'var': 'formData', 'type': 'form_data'},
        ],
    },
}


# ─── Validation presets ─────────────────────────────────────────────────────

VALIDATION_PRESETS = {
    'zod': [
        'safeParse(', '.parse(', 'safeParse (',
        'z.object(', 'z.string(', 'z.number(', 'z.array(',
        'Schema.parse', 'schema.safeParse', 'schema.parse',
    ],
    'yup': [
        '.validate(', '.validateSync(',
        'yup.object(', 'yup.string(', 'yup.number(',
    ],
    'joi': [
        'Joi.object(', 'Joi.string(', 'Joi.number(',
        '.validateAsync(', '.validate(',
    ],
    'valibot': [
        'parse(', 'safeParse(', 'v.object(', 'v.string(',
    ],
    'arktype': [
        'type(', 'scope(',
    ],
}


# ─── Universal defaults (always active) ────────────────────────────────────

UNIVERSAL_STATE_METHODS = frozenset({
    'setState', 'dispatch', 'forceUpdate',
    'push', 'splice',
})

UNIVERSAL_FS_METHODS = frozenset({
    'writeFile', 'writeFileSync', 'mkdir', 'mkdirSync',
    'rm', 'rmSync', 'unlink', 'unlinkSync',
    'rename', 'renameSync', 'copyFile', 'copyFileSync',
})

UNIVERSAL_COOKIE_METHODS = frozenset({'set', 'delete'})


# ─── SinkRegistry class ────────────────────────────────────────────────────

class SinkRegistry:
    """Project-aware sink registry loaded from .baseplain/stack.json."""

    def __init__(self, scan_root: Path):
        self.scan_root = scan_root
        config = self._load_config()
        self._build(config)

    def _load_config(self) -> Optional[Dict]:
        """Load .baseplain/stack.json from scan_root or its parent."""
        for base in (self.scan_root, self.scan_root.parent):
            for name in ('stack.json', 'stack.yaml', 'stack.yml'):
                path = base / '.baseplain' / name
                if path.exists():
                    try:
                        with open(path, 'r') as f:
                            if name.endswith('.json'):
                                config = json.load(f)
                            else:
                                config = self._parse_simple_yaml(f.read())
                            print(f"  📦 Loaded stack config: {path}", file=sys.stderr)
                            return config
                    except Exception as e:
                        print(f"  ⚠ Error loading {path}: {e}", file=sys.stderr)
        return None

    def _build(self, config: Optional[Dict]):
        """Build all pattern sets from config + presets."""
        if config:
            stack = config.get('stack', {})
            orm_names = stack.get('orm', 'prisma')
            fw_name = stack.get('framework', 'nextjs')
            val_names = stack.get('validation', 'zod')
        else:
            orm_names = 'prisma'
            fw_name = 'nextjs'
            val_names = 'zod'

        # Normalize to lists
        if isinstance(orm_names, str):
            orm_names = [orm_names]
        if isinstance(val_names, str):
            val_names = [val_names]

        # ── DB patterns (merge all selected ORMs) ──
        self.db_write_methods: Set[str] = set()
        self.db_read_methods: Set[str] = set()
        self.db_chain_markers: List[str] = []
        self.db_text_markers: List[str] = []
        self.external_text_markers: List[str] = []

        self.active_orms: List[str] = list(orm_names)
        self.db_text_marker_to_orm: Dict[str, str] = {}

        for orm in orm_names:
            preset = ORM_PRESETS.get(orm, {})
            self.db_write_methods |= preset.get('db_write_methods', set())
            self.db_read_methods |= preset.get('db_read_methods', set())
            self.db_chain_markers.extend(preset.get('db_chain_markers', []))
            self.db_text_markers.extend(preset.get('db_text_markers', []))
            self.external_text_markers.extend(preset.get('external_text_markers', []))
            for marker in preset.get('db_text_markers', []):
                self.db_text_marker_to_orm[marker] = orm

        # ── State patterns (universal + custom) ──
        self.state_methods: Set[str] = set(UNIVERSAL_STATE_METHODS)
        self.detect_set_pattern: bool = True  # setX() where X is uppercase

        if config:
            custom_state = config.get('custom_state_methods', [])
            self.state_methods |= set(custom_state)

        # ── Custom event / queue / cache patterns (from stack.json) ──
        # These are project-specific call patterns used by mutations/data-flow tools
        self.custom_event_patterns: List[str] = config.get('custom_event_patterns', []) if config else []
        self.custom_queue_patterns: List[str] = config.get('custom_queue_patterns', []) if config else []
        self.custom_cache_patterns: List[str] = config.get('custom_cache_patterns', []) if config else []

        # ── Custom client variable names (from --mutations-discover) ──
        # Redis/cache clients imported under non-standard aliases (kv, cache, store, upstash)
        self.custom_redis_client_names: List[str] = config.get('custom_redis_client_names', []) if config else []
        # DB clients wrapped under non-standard variable names (client, prismaClient, dbClient)
        self.custom_db_client_names: List[str] = config.get('custom_db_client_names', []) if config else []
        # BullMQ/queue instances with non-obvious names (mailer, scheduler)
        self.custom_queue_client_names: List[str] = config.get('custom_queue_client_names', []) if config else []

        # ── Framework patterns ──
        fw_preset = FRAMEWORK_PRESETS.get(fw_name, FRAMEWORK_PRESETS['nextjs'])
        self.entry_files: FrozenSet[str] = fw_preset.get('entry_files', frozenset())
        self.consumed_exports: FrozenSet[str] = fw_preset.get('consumed_exports', frozenset())
        self.noise_functions: FrozenSet[str] = fw_preset.get('noise_functions', frozenset())
        self.cache_mutations: Set[str] = set(fw_preset.get('cache_mutations', set()))
        self.route_file_markers: List[str] = fw_preset.get('route_file_markers', [])
        self.handler_names: List[str] = fw_preset.get('handler_names', [])
        self.input_patterns: List[Dict] = fw_preset.get('input_patterns', [])

        # ── Validation patterns (merge all selected) ──
        self.validation_patterns: List[str] = []
        for val in val_names:
            self.validation_patterns.extend(VALIDATION_PRESETS.get(val, []))

        # Custom validation patterns from config
        if config:
            self.validation_patterns.extend(config.get('custom_validation_patterns', []))

        # ── Custom sink functions ──
        self.custom_external_functions: List[str] = []
        if config:
            self.custom_external_functions = config.get('custom_external_functions', [])

        # ── FS methods (universal) ──
        self.fs_methods = UNIVERSAL_FS_METHODS
        self.cookie_methods = UNIVERSAL_COOKIE_METHODS

        # ── Known domains for annotation validation ──
        self.known_domains: Optional[Set[str]] = None
        if config and 'known_domains' in config:
            self.known_domains = set(d.lower() for d in config['known_domains'])

        # ── AI response patterns ──
        self.ai_response_markers = ['.args', 'functionCall', 'fc.']
        if config and 'ai_response_markers' in config:
            self.ai_response_markers = config['ai_response_markers']

        # ── Ecosystem intelligence (from stack.json "ecosystem" section) ──
        # Populated by --stack-discover --write. Consumed by all analysis tools.
        eco = (config or {}).get('ecosystem', {})

        # Trusted sources auto-derived from auth provider
        self.auto_trusted_sources: List[str] = []
        for pkg in eco.get('auth', []):
            for src in AUTH_TRUSTED_SOURCES.get(pkg, []):
                if src not in self.auto_trusted_sources:
                    self.auto_trusted_sources.append(src)

        # Auth guard / session function names from auth provider
        self.auto_auth_guards: List[str] = []
        for pkg in eco.get('auth', []):
            for guard in AUTH_GUARD_PATTERNS.get(pkg, []):
                if guard not in self.auto_auth_guards:
                    self.auto_auth_guards.append(guard)

        # Safe sinks auto-derived from observability + email + logging
        self.auto_safe_sinks: List[str] = []
        for cat in ('observability', 'logging'):
            for pkg in eco.get(cat, []):
                for sink in OBSERVABILITY_SAFE_SINKS.get(pkg, []):
                    if sink not in self.auto_safe_sinks:
                        self.auto_safe_sinks.append(sink)
        for pkg in eco.get('email', []):
            for sink in EMAIL_SAFE_SINKS.get(pkg, []):
                if sink not in self.auto_safe_sinks:
                    self.auto_safe_sinks.append(sink)

        # Payment webhook route prefixes to auto-exempt from tenant isolation
        self.payment_exempt_prefixes: List[str] = []
        for pkg in eco.get('payments', []):
            for prefix in PAYMENT_EXEMPT_PREFIXES.get(pkg, []):
                if prefix not in self.payment_exempt_prefixes:
                    self.payment_exempt_prefixes.append(prefix)

        # Queue provider write methods (extends built-in BullMQ detection)
        self.queue_provider_write_methods: Set[str] = set()
        for pkg in eco.get('queue', []):
            self.queue_provider_write_methods.update(QUEUE_WRITE_METHODS.get(pkg, []))

        # Cache client class names from detected cache providers
        self.auto_cache_client_classes: List[str] = []
        for pkg in eco.get('cache', []):
            for cls in CACHE_CLIENT_CLASSES.get(pkg, []):
                if cls not in self.auto_cache_client_classes:
                    self.auto_cache_client_classes.append(cls)

    # ─── Classification methods ─────────────────────────────────────────

    # Third-party SDK namespaces that are never database clients even though
    # their method chains look like ORM chains (e.g. stripe.checkout.sessions.create)
    _NON_DB_CHAIN_PREFIXES: frozenset = frozenset({
        # Payments
        'stripe', 'paddle', 'paypal', 'braintree', 'adyen', 'square',
        # Auth
        'clerk', 'auth0', 'okta', 'supertokens', 'kinde',
        # Email / SMS
        'resend', 'sendgrid', 'mailgun', 'mailchimp', 'postmark', 'nodemailer',
        'twilio', 'vonage', 'messagebird',
        # Observability
        'sentry', 'datadog', 'newrelic', 'posthog', 'amplitude', 'segment',
        'mixpanel', 'rollbar', 'bugsnag', 'logrocket', 'fullstory',
        # Storage / CDN
        'cloudinary', 's3', 'storage', 'bucket', 'cdn',
        # HTTP / networking
        'axios', 'fetch', 'http', 'https', 'request', 'got', 'superagent',
        # Queue / job
        'bull', 'queue', 'inngest', 'qstash', 'agenda', 'boss',
        # Infra
        'aws', 'gcp', 'azure', 'firebase', 'pusher',
        'socket', 'io', 'ws',
        # Logging
        'logger', 'log', 'console', 'pino', 'winston',
        # Framework objects (never DB)
        'router', 'app', 'server', 'express', 'fastify', 'hono', 'next',
        # Testing
        'jest', 'expect', 'test', 'vi', 'cy',
    })

    def is_db_chain(self, parts: list) -> bool:
        """Check if a member expression chain is a DB call."""
        all_markers = list(self.db_chain_markers) + list(self.custom_db_client_names)
        for marker in all_markers:
            if marker in parts:
                return True
        # Fallback: method is in write/read set and model name looks like lowercase.
        # Exclude this.* chains (Map/Set/instance methods) and known non-DB namespaces
        # (e.g. stripe.checkout.sessions.create should NOT become a DB write).
        if (len(parts) >= 3 and
            parts[0] != 'this' and
            parts[0] not in self._NON_DB_CHAIN_PREFIXES and
            parts[-1] in (self.db_write_methods | self.db_read_methods) and
            parts[-2][0:1].islower()):
            return True
        return False

    def extract_db_model(self, parts: list) -> str:
        """Extract the model/table name from a DB call chain."""
        for marker in self.db_chain_markers:
            if marker in parts:
                idx = parts.index(marker)
                if idx + 1 < len(parts) - 1:
                    return parts[idx + 1]
        return '<unknown>'

    def is_db_write_method(self, method: str) -> bool:
        return method in self.db_write_methods

    def uses_orm(self, orm_name: str) -> bool:
        """Check if a specific ORM is in the active stack."""
        return orm_name in self.active_orms

    def get_orm_for_marker(self, marker: str) -> str:
        """Get ORM name for a db_text_marker. Returns 'unknown' if not mapped."""
        return self.db_text_marker_to_orm.get(marker, 'unknown')

    def is_db_read_method(self, method: str) -> bool:
        return method in self.db_read_methods

    def is_state_mutation(self, method: str) -> bool:
        if method in self.state_methods:
            return True
        if self.detect_set_pattern and method.startswith('set') and len(method) > 3 and method[3].isupper():
            return True
        return False

    def is_cache_mutation(self, method: str) -> bool:
        return method in self.cache_mutations

    def is_fs_method(self, method: str) -> bool:
        return method in self.fs_methods

    def is_noise_function(self, name: str) -> bool:
        return name in self.noise_functions

    def is_route_file(self, rel_path: str) -> bool:
        """Check if a file is a route handler file."""
        for marker in self.route_file_markers:
            if marker in rel_path:
                return True
        return False

    def is_entry_file(self, filename: str) -> bool:
        return filename in self.entry_files

    def is_consumed_export(self, name: str) -> bool:
        return name in self.consumed_exports

    def is_validation_line(self, line: str) -> bool:
        return any(pat in line for pat in self.validation_patterns)

    def find_db_text_sink(self, line: str, methods: list) -> Optional[str]:
        """Check if a source line matches a DB text pattern.

        Returns the matched marker (e.g., 'prisma') or None.
        """
        for marker in self.db_text_markers:
            base = marker.rstrip('.').rstrip('(')
            if base in line:
                for method in methods:
                    if method + '(' in line:
                        return base
        return None

    # ─── Simple YAML parser fallback ────────────────────────────────────

    @staticmethod
    def _parse_simple_yaml(text: str) -> Dict:
        """Parse minimal YAML subset for stack config."""
        import re
        result = {}
        current_key = None
        current_list = None

        for line in text.split('\n'):
            stripped = line.strip()
            if not stripped or stripped.startswith('#'):
                continue

            # Top-level key: value
            m = re.match(r'^(\w+):\s*(.+)$', stripped)
            if m and not stripped.startswith('-'):
                key = m.group(1)
                val = m.group(2).strip()
                if val.startswith('['):
                    try:
                        result[key] = json.loads(val)
                    except json.JSONDecodeError:
                        result[key] = val.strip('"\'')
                elif val.startswith('{'):
                    try:
                        result[key] = json.loads(val)
                    except json.JSONDecodeError:
                        result[key] = val
                else:
                    result[key] = val.strip('"\'')
                current_key = key
                current_list = None
                continue

            # Nested key under object
            m = re.match(r'^(\w+):\s*$', stripped)
            if m:
                key = m.group(1)
                result[key] = {}
                current_key = key
                current_list = None
                continue

            # Sub-key: value
            m = re.match(r'^(\w+):\s*(.+)$', stripped)
            if m and current_key and isinstance(result.get(current_key), dict):
                sub_key = m.group(1)
                val = m.group(2).strip()
                if val.startswith('['):
                    try:
                        result[current_key][sub_key] = json.loads(val)
                    except json.JSONDecodeError:
                        result[current_key][sub_key] = val.strip('"\'')
                else:
                    result[current_key][sub_key] = val.strip('"\'')
                continue

            # List item
            m = re.match(r'^-\s+(.+)$', stripped)
            if m and current_key:
                val = m.group(1).strip('"\'')
                if not isinstance(result.get(current_key), list):
                    result[current_key] = []
                result[current_key].append(val)

        # Wrap in 'stack' key if needed
        if 'stack' not in result and ('orm' in result or 'framework' in result):
            stack = {}
            for k in ('orm', 'framework', 'validation'):
                if k in result:
                    stack[k] = result.pop(k)
            result['stack'] = stack

        return result
