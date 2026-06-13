"""
Annotation drift detection for baseplain.

Validates that @DEPENDS, @DOMAIN, and @CRITICAL annotations match
the actual code. Catches stale references, missing declarations,
orphaned dependencies, and contract contradictions.
"""

from pathlib import Path
from typing import List, Dict, Optional, Set
import re
import sys


# Imports to skip when checking missing @DEPENDS (infrastructure, not architectural)
SKIP_IMPORT_PATTERNS = frozenset({
    'react', 'next', 'next-intl', '@heroui', '@heroicons', 'sonner',
    '@sentry', 'date-fns', 'framer-motion', 'zod', '@prisma/client',
    'clsx', 'tailwind-merge', 'class-variance-authority',
    'isomorphic-dompurify', 'react-hook-form', 'react-dropzone',
    'react-markdown',
})

# Import path segments to skip (common infrastructure)
SKIP_IMPORT_SEGMENTS = frozenset({
    'logger', 'prisma', 'types', 'constants', 'config',
    'i18n', 'navigation', 'routing', 'utils', 'helpers',
    'auth', 'client', 'server', 'shared', 'common',
    'ui', 'icons', 'hooks', 'contexts', 'providers',
    'toast', 'seo', 'analytics', 'store',
})

# Known valid domains
KNOWN_DOMAINS = frozenset({
    'builder', 'builder-chat', 'forms', 'forms-chat', 'listings',
    'listings-chat', 'auth', 'billing', 'media', 'ai', 'ai-builder',
    'cards', 'team', 'admin', 'email', 'i18n', 'tracking', 'public',
    'onboarding', 'ui', 'data',
})


def validate_annotations(
    annotation_map: Dict[str, Dict[str, str]],
    symbol_table,
    scan_root: Path,
    checks: Optional[str] = None,
) -> Dict:
    """Validate annotations against actual code.

    Args:
        annotation_map: {abs_file_path: {TAG: value}}
        symbol_table: populated SymbolTable with imports
        scan_root: scan root for relative paths
        checks: 'depends', 'domain', 'critical', 'orphaned', or None for all

    Returns:
        {
            'stale_depends': [...],
            'missing_depends': [...],
            'missing_domain': [...],
            'orphaned_refs': [...],
            'critical_contradictions': [...],
            'summary': {...},
        }
    """
    run_all = checks is None
    run_depends = run_all or checks == 'depends'
    run_domain = run_all or checks == 'domain'
    run_critical = run_all or checks == 'critical'
    run_orphaned = run_all or checks == 'orphaned'
    run_called_by = run_all or checks == 'called-by'

    # Build a set of all file basenames for orphan checking
    all_file_basenames = set()
    all_file_paths = set()
    for fp in list(symbol_table.exports.keys()) + list(symbol_table.imports.keys()):
        all_file_paths.add(fp)
        name = Path(fp).stem  # filename without extension
        all_file_basenames.add(name.lower())
        # Also add hyphenated/camelCase variants
        all_file_basenames.add(name.lower().replace('-', ''))
        all_file_basenames.add(name.lower().replace('_', ''))

    results = {
        'stale_depends': [],
        'missing_depends': [],
        'missing_domain': [],
        'orphaned_refs': [],
        'critical_contradictions': [],
        'called_by_violations': [],
    }

    for file_path, annotations in annotation_map.items():
        rel_path = str(Path(file_path).relative_to(scan_root))
        imports = symbol_table.imports.get(file_path, [])

        # Build set of import path segments for this file
        import_segments = set()
        import_paths = []
        for imp in imports:
            if imp.source_specifier:
                import_paths.append(imp.source_specifier)
                # Extract meaningful segments
                for seg in imp.source_specifier.split('/'):
                    seg_clean = seg.lstrip('@').lower()
                    if seg_clean and seg_clean not in ('.', '..'):
                        import_segments.add(seg_clean)

        # ── Check 1 & 4: Stale @DEPENDS and orphaned references ──
        depends_value = annotations.get('DEPENDS', '')
        if depends_value and (run_depends or run_orphaned):
            depends_items = _parse_depends(depends_value)

            for dep_name in depends_items:
                dep_lower = dep_name.lower().strip()
                if not dep_lower or len(dep_lower) < 3:
                    continue

                # Check 1: Stale — declared but not imported
                if run_depends:
                    matched = _dep_matches_imports(dep_lower, import_segments, import_paths)
                    if not matched:
                        results['stale_depends'].append({
                            'file': rel_path,
                            'dep': dep_name,
                            'reason': f'File does NOT import from "{dep_name}"',
                        })

                # Check 4: Orphaned — no file in codebase matches
                if run_orphaned and _looks_like_file_reference(dep_name):
                    dep_normalized = dep_lower.replace('-', '').replace('_', '')
                    file_exists = (dep_normalized in all_file_basenames or
                                   any(dep_lower in fp.lower() for fp in all_file_paths))
                    if not file_exists:
                        results['orphaned_refs'].append({
                            'file': rel_path,
                            'dep': dep_name,
                            'reason': f'No file matching "{dep_name}" found in codebase',
                        })

        # ── Check 2: Missing @DEPENDS (imported but not declared) ──
        if run_depends and annotations:  # only check files that have annotations
            significant_imports = _get_significant_imports(imports, rel_path)
            if significant_imports and depends_value:
                depends_lower = depends_value.lower()
                for imp_name, imp_specifier in significant_imports:
                    if not _dep_matches_text(imp_name, depends_lower):
                        results['missing_depends'].append({
                            'file': rel_path,
                            'import': imp_specifier,
                            'import_name': imp_name,
                            'reason': f'Imports from "{imp_name}" but @DEPENDS doesn\'t mention it',
                        })

        # ── Check 3: @DOMAIN validation ──
        if run_domain and annotations:
            domain = annotations.get('DOMAIN', '')
            if not domain:
                # Has annotations but no @DOMAIN
                results['missing_domain'].append({
                    'file': rel_path,
                    'reason': 'Has annotations but no @DOMAIN tag',
                    'suggestion': _suggest_domain(rel_path),
                })
            else:
                domain_clean = domain.split(',')[0].strip().lower()
                if domain_clean and domain_clean not in KNOWN_DOMAINS:
                    results['missing_domain'].append({
                        'file': rel_path,
                        'reason': f'@DOMAIN "{domain_clean}" not in known domain list',
                        'suggestion': f'Known domains: {", ".join(sorted(KNOWN_DOMAINS))}',
                    })

        # ── Check 5: @CRITICAL contradiction detection ──
        if run_critical:
            critical = annotations.get('CRITICAL', '')
            if critical:
                contradictions = _check_critical(critical, file_path, rel_path)
                results['critical_contradictions'].extend(contradictions)

    # ── Check 6: @called-by inline annotation enforcement ──
    if run_called_by:
        all_source_files = list(set(symbol_table.exports.keys()) |
                                set(symbol_table.imports.keys()))
        for fp in all_source_files:
            if fp.endswith('.d.ts') or '.test.' in fp or '.spec.' in fp:
                continue
            called_by_anns = _find_called_by_annotations(fp)
            for ann in called_by_anns:
                func_name = ann['func_name']
                caller_spec = ann['caller_spec']
                consumers = symbol_table.get_consumers_of_symbol(fp, func_name)
                rel = str(Path(fp).relative_to(scan_root))
                if not consumers:
                    results['called_by_violations'].append({
                        'file': rel,
                        'func': func_name,
                        'declared_caller': caller_spec,
                        'line': ann['line'],
                        'reason': f'0 callers found — declared caller "{caller_spec}" never imports it',
                        'severity': 'CRITICAL',
                    })
                else:
                    # Verify the specific declared caller imports it (if file#fn specified)
                    if '#' in caller_spec or '.' in caller_spec:
                        caller_file_hint = caller_spec.split('#')[0].strip()
                        matched = any(caller_file_hint in c for c in consumers)
                        if not matched:
                            results['called_by_violations'].append({
                                'file': rel,
                                'func': func_name,
                                'declared_caller': caller_spec,
                                'line': ann['line'],
                                'reason': (f'Has {len(consumers)} caller(s) but not from '
                                           f'declared "{caller_file_hint}"'),
                                'severity': 'WARNING',
                            })

    # Summary
    results['summary'] = {
        'stale': len(results['stale_depends']),
        'missing': len(results['missing_depends']),
        'domain_issues': len(results['missing_domain']),
        'orphaned': len(results['orphaned_refs']),
        'critical': len(results['critical_contradictions']),
        'called_by': len(results['called_by_violations']),
        'total': (len(results['stale_depends']) + len(results['missing_depends']) +
                  len(results['missing_domain']) + len(results['orphaned_refs']) +
                  len(results['critical_contradictions']) +
                  len(results['called_by_violations'])),
    }

    return results


# ─── @DEPENDS helpers ────────────────────────────────────────────────────────

def _parse_depends(value: str) -> List[str]:
    """Parse @DEPENDS value into individual dependency names.

    Handles: "ai-route-guard, credential-resolver, feature-service"
    Also: "ai-route-guard - guards quota consumption"
    Also: "theme-registry → theme config for field catalog"
    Also: "/api/cards/[id]/publish - unpublish API endpoint"
    """
    # Split on common delimiters
    parts = re.split(r'[,\n]', value)
    items = []
    for part in parts:
        # Strip descriptions after →, :, (, //
        # But be careful with - : only split if followed by space+word (not kebab-case)
        cleaned = re.split(r'\s*[→:(//]|\s+-\s+', part)[0].strip()
        # Strip trailing noise words
        cleaned = re.sub(r'\s+(type|component|module|service|file|for|from|via|of|and|the)\b.*$',
                          '', cleaned, flags=re.IGNORECASE).strip()
        # Strip leading "* " or "- " from markdown list items
        cleaned = re.sub(r'^[\*\-]\s+', '', cleaned).strip()
        if cleaned and len(cleaned) >= 3:
            items.append(cleaned)
    return items


def _dep_matches_imports(dep_lower: str, import_segments: Set[str],
                          import_paths: List[str]) -> bool:
    """Check if a @DEPENDS entry matches any actual import."""
    # Strip file extensions from dep name: "BackButton.tsx" → "backbutton"
    dep_stem = re.sub(r'\.(tsx?|jsx?|js|json|md)$', '', dep_lower)
    dep_normalized = dep_stem.replace('-', '').replace('_', '').replace('.', '')

    # Direct segment match
    if dep_lower in import_segments or dep_stem in import_segments:
        return True

    # Normalized match (kebab-case vs camelCase vs PascalCase)
    for seg in import_segments:
        seg_normalized = seg.replace('-', '').replace('_', '').replace('.', '')
        if dep_normalized == seg_normalized:
            return True

    # Substring match in full import paths
    for path in import_paths:
        path_lower = path.lower()
        if dep_lower in path_lower or dep_stem in path_lower:
            return True

    # Also check if any import specifier's filename stem matches
    for path in import_paths:
        path_stem = Path(path).stem.lower().replace('-', '').replace('_', '')
        if dep_normalized == path_stem:
            return True

    return False


def _dep_matches_text(imp_name: str, depends_text: str) -> bool:
    """Check if an import name is mentioned in @DEPENDS text."""
    imp_lower = imp_name.lower()
    imp_normalized = imp_lower.replace('-', '').replace('_', '')

    if imp_lower in depends_text:
        return True
    if imp_normalized in depends_text.replace('-', '').replace('_', ''):
        return True

    return False


def _get_significant_imports(imports: list, file_rel_path: str) -> List[tuple]:
    """Get imports that should be declared in @DEPENDS.

    Returns list of (meaningful_name, full_specifier).
    Filters out infrastructure imports, type-only imports, and local relative imports.
    """
    significant = []
    file_dir = str(Path(file_rel_path).parent)

    for imp in imports:
        spec = imp.source_specifier or ''

        # Skip type-only imports
        if imp.is_type_only:
            continue

        # Skip external packages
        if any(spec.startswith(pkg) or f'/{pkg}' in spec for pkg in SKIP_IMPORT_PATTERNS):
            continue

        # Skip infrastructure imports
        segments = spec.split('/')
        if any(seg.lower() in SKIP_IMPORT_SEGMENTS for seg in segments):
            continue

        # Skip all relative imports — within the same feature area
        if spec.startswith('./') or spec.startswith('../'):
            continue

        # Only flag cross-feature @/ imports (different top-level directory)
        # @/features/builder/... importing from @/features/listings/... = cross-feature
        # @/features/builder/... importing from @/features/builder/... = same feature, skip
        if spec.startswith('@/'):
            file_feature = _extract_feature_area(file_rel_path)
            import_feature = _extract_feature_area(spec.replace('@/', ''))
            if file_feature and import_feature and file_feature == import_feature:
                continue

        # Extract meaningful name from path
        meaningful = _extract_dep_name(spec)
        if meaningful and len(meaningful) >= 3:
            significant.append((meaningful, spec))

    return significant


_NPM_PACKAGES = frozenset({
    'react', 'next', 'next-intl', 'zod', 'prisma', 'sonner', 'framer-motion',
    'date-fns', 'react-markdown', 'react-hook-form', 'react-dropzone',
    'isomorphic-dompurify', 'sharp', 'stripe', 'resend', 'heic-to',
    'simplebar-react', 'recharts', 'tailwindcss', 'autoprefixer',
    'postcss', 'typescript', 'eslint', 'prettier', 'next-auth',
    'bcrypt', '@sentry/nextjs', '@heroui/react', '@heroicons/react',
})

_SKIP_LITERALS = frozenset({
    'none', 'n/a', 'na', 'nil', 'null', 'undefined', 'self',
})

_SKIP_SUFFIXES = frozenset({
    'table', 'column', 'schema', 'db', 'database', 'migration',
    'index', 'enum', 'model',
})


def _looks_like_file_reference(name: str) -> bool:
    """Check if a @DEPENDS entry looks like a file/module reference.

    ACCEPT: kebab-case with hyphens (ai-route-guard), paths with /
    REJECT: npm packages, "None", DB table names, PascalCase types,
            camelCase function names, descriptions with spaces
    """
    name = name.strip()
    lower = name.lower()

    # Skip literal "None", "N/A"
    if lower in _SKIP_LITERALS:
        return False

    # Skip npm packages (known list + heuristic: contains hyphen but no / or @/)
    if lower in _NPM_PACKAGES:
        return False
    # Heuristic: bare package names without @/ path prefix
    # "vcard-creator", "posthog-node" — these are npm packages
    if '-' in name and '/' not in name and not name.startswith('@/'):
        # Check: does it exist as an actual file in the codebase?
        # If not, it's probably an npm package
        # (We'll let the orphan check handle this — if it doesn't match a file, it's flagged)
        pass  # keep it, let the file-existence check below handle it

    # Skip database references: "google_reviews_feed table", "users column",
    # prisma.model.method, db table names (snake_case with no path separators)
    if any(lower.endswith(f' {s}') or lower.endswith(f'_{s}') for s in _SKIP_SUFFIXES):
        return False
    if lower.startswith('prisma.') or lower.startswith('tx.'):
        return False

    # Skip CSS/asset files (not code modules)
    if re.search(r'\.(css|scss|svg|png|jpg|json)$', lower):
        return False

    # Skip environment variables (process.env.X, .env)
    if 'process.env' in lower or lower == '.env':
        return False

    # Skip constants (ALL_CAPS_SNAKE)
    if re.match(r'^[A-Z][A-Z0-9_]+$', name):
        return False

    # Skip DB column references (snake_case with dots like card.is_homepage)
    if '.' in name and re.match(r'^[a-z_]+\.[a-z_]+$', name):
        return False

    # Skip descriptions with spaces (more than one word)
    if ' ' in name:
        return False

    # Skip PascalCase single words — TypeScript type names (CtaType, MessengerType)
    if re.match(r'^[A-Z][a-zA-Z]+$', name) and '-' not in name and '/' not in name:
        return False

    # Skip camelCase — function names (compressToAvif, parseBusinessInput)
    if re.match(r'^[a-z]+[A-Z][a-zA-Z]+$', name) and '-' not in name and '/' not in name:
        return False

    # Skip plain snake_case without hyphens — likely DB table names
    if re.match(r'^[a-z]+_[a-z_]+$', name) and '-' not in name and '/' not in name:
        return False

    # ACCEPT: contains path separator → definitely a file reference
    if '/' in name:
        return True

    # ACCEPT: kebab-case with hyphens → module name
    if '-' in name:
        return True

    # ACCEPT: has file extension
    if re.search(r'\.\w{2,4}$', name):
        return True

    # ACCEPT: snake_case → likely a module/file
    if '_' in name:
        return True

    return False


def _extract_feature_area(path: str) -> Optional[str]:
    """Extract the top-level feature area from a path.

    features/builder/lib/field-registry.ts → 'features/builder'
    lib/stripe/webhooks/processor.ts → 'lib/stripe'
    app/api/ai/generate/route.ts → 'app/api/ai'
    """
    parts = path.replace('@/', '').split('/')
    if len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    return parts[0] if parts else None


def _extract_dep_name(specifier: str) -> str:
    """Extract a meaningful dependency name from an import specifier."""
    # @/lib/features/ai-route-guard → ai-route-guard
    # @/features/builder/lib/field-registry → field-registry
    # ../../executors/registry → registry
    parts = specifier.replace('@/', '').split('/')
    # Take the last meaningful segment
    for part in reversed(parts):
        if part and part not in ('.', '..', 'lib', 'src', 'index'):
            return part
    return ''


# ─── @DOMAIN helpers ─────────────────────────────────────────────────────────

def _suggest_domain(rel_path: str) -> str:
    """Suggest a @DOMAIN based on the file's directory path."""
    lower = rel_path.lower()
    for domain in KNOWN_DOMAINS:
        if domain in lower:
            return f'Suggested: {domain} (from directory path)'
    return 'Could not infer domain from path'


# ─── @called-by helpers ──────────────────────────────────────────────────────

_CALLED_BY_RE = re.compile(r'//\s*@called-by\s+(.+)', re.IGNORECASE)
_FUNC_DEF_RE = re.compile(
    r'(?:exports\.|module\.exports\.)(\w+)\s*='   # exports.fn =
    r'|(?:async\s+)?function\s+(\w+)'              # function fn / async function fn
    r'|(?:const|let|var)\s+(\w+)\s*='             # const fn =
)


def _find_called_by_annotations(file_path: str) -> List[Dict]:
    """Scan a source file for // @called-by annotations above function definitions.

    Format:
      // @called-by payment.service.js#processWebhookEvent
      exports.handlePaylinkPaymentComplete = async (paymentId) => { ... }

    Returns list of {'func_name': str, 'caller_spec': str, 'line': int}.
    """
    result = []
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
    except Exception:
        return result

    for i, line in enumerate(lines):
        m = _CALLED_BY_RE.search(line)
        if not m:
            continue
        caller_spec = m.group(1).strip()

        # Look ahead up to 5 lines for the function definition
        func_name = None
        for j in range(i + 1, min(i + 6, len(lines))):
            next_line = lines[j]
            fm = _FUNC_DEF_RE.search(next_line)
            if fm:
                # Pick the first non-None capturing group
                func_name = fm.group(1) or fm.group(2) or fm.group(3)
                break
            # Skip blank lines and other comment lines
            stripped = next_line.strip()
            if stripped and not stripped.startswith('//') and not stripped.startswith('*'):
                break

        if func_name:
            result.append({
                'func_name': func_name,
                'caller_spec': caller_spec,
                'line': i + 1,
            })

    return result


# ─── @CRITICAL helpers ───────────────────────────────────────────────────────

def _check_critical(critical_text: str, file_path: str, rel_path: str) -> List[Dict]:
    """Check if @CRITICAL rules are contradicted by the actual code.

    Uses targeted patterns instead of naive keyword matching:
    - "NO explicit save" → looks for save() or saveChanges() function CALLS
    - "NEVER import from X" → checks actual imports
    - "MUST call X" → checks for X() call pattern
    """
    contradictions = []

    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            code = f.read()
    except Exception:
        return contradictions

    # Strip JSDoc blocks to avoid self-matching
    code_clean = re.sub(r'/\*\*[\s\S]*?\*/', '', code)
    # Strip single-line comments
    code_clean = re.sub(r'//[^\n]*', '', code_clean)

    # Pattern 1: "NO explicit X calls" / "NEVER call X" / "NO X()"
    # Look for prohibition of specific function calls
    for match in re.finditer(
        r'\b(?:NO|NEVER|DONT|DON\'T|DO NOT|MUST NOT)\b[^.]*?\b([a-zA-Z]\w{2,})\s*(?:calls?|invocation)',
        critical_text, re.IGNORECASE
    ):
        func = match.group(1)
        if re.search(rf'\b{re.escape(func)}\s*\(', code_clean):
            contradictions.append({
                'file': rel_path,
                'rule': f'@CRITICAL prohibits {func}() calls',
                'finding': f'File contains {func}() call',
            })

    # Pattern 2: "NEVER import from X" / "cannot import X"
    for match in re.finditer(
        r'\b(?:NEVER|CANNOT|MUST NOT|DO NOT)\s+import\s+(?:from\s+)?["\']?([a-zA-Z@/._-]+)',
        critical_text, re.IGNORECASE
    ):
        forbidden = match.group(1)
        if re.search(rf'from\s+["\'][^"\']*{re.escape(forbidden)}', code_clean):
            contradictions.append({
                'file': rel_path,
                'rule': f'@CRITICAL prohibits importing from {forbidden}',
                'finding': f'File imports from {forbidden}',
            })

    # Pattern 3: "MUST call X" / "ALWAYS call X()" — check the named function is called
    for match in re.finditer(
        r'\b(?:MUST|ALWAYS)\s+(?:call|invoke|use)\s+([a-zA-Z]\w{2,})',
        critical_text, re.IGNORECASE
    ):
        func = match.group(1)
        # Skip common English words
        if func.lower() in ('the', 'this', 'that', 'function', 'method',
                              'before', 'after', 'every', 'each'):
            continue
        if not re.search(rf'\b{re.escape(func)}\s*\(', code_clean):
            contradictions.append({
                'file': rel_path,
                'rule': f'@CRITICAL requires calling {func}()',
                'finding': f'File does NOT call {func}()',
            })

    # Pattern 4: "MUST release" / "MUST refund" + specific function pattern
    # "Every failure path MUST call releaseAiRouteQuotas"
    for match in re.finditer(
        r'MUST\s+(?:call\s+)?([a-z][a-zA-Z]{5,})\b',
        critical_text
    ):
        func = match.group(1)
        if func.lower() in ('always', 'before', 'after', 'ensure', 'verify',
                              'return', 'include', 'handle', 'contain', 'follow'):
            continue
        if not re.search(rf'\b{re.escape(func)}\s*\(', code_clean):
            contradictions.append({
                'file': rel_path,
                'rule': f'@CRITICAL requires {func}()',
                'finding': f'File does NOT call {func}()',
            })

    return contradictions


# ─── Formatting ──────────────────────────────────────────────────────────────

def format_validate_annotations(result: Dict) -> str:
    """Format annotation validation results."""
    if result.get('error'):
        return f"\n  ⚠ {result['error']}\n"

    summary = result['summary']
    lines = [
        f"\n{'═' * 60}",
        f"  ANNOTATION VALIDATION",
        f"{'═' * 60}",
    ]

    # Stale @DEPENDS
    stale = result['stale_depends']
    if stale:
        lines.append(f"\n  STALE @DEPENDS — declared but not imported ({len(stale)}):")
        current_file = None
        for item in stale:
            if item['file'] != current_file:
                current_file = item['file']
                lines.append(f"\n    {current_file}:")
            lines.append(f"      @DEPENDS mentions \"{item['dep']}\"")
            lines.append(f"      ✗ {item['reason']}")

    # Missing @DEPENDS
    missing = result['missing_depends']
    if missing:
        lines.append(f"\n  MISSING @DEPENDS — imported but not declared ({len(missing)}):")
        current_file = None
        for item in missing[:50]:  # cap display
            if item['file'] != current_file:
                current_file = item['file']
                lines.append(f"\n    {current_file}:")
            lines.append(f"      Imports from \"{item['import_name']}\" ({item['import']})")
        if len(missing) > 50:
            lines.append(f"\n    ... and {len(missing) - 50} more")

    # @DOMAIN issues
    domain_issues = result['missing_domain']
    if domain_issues:
        lines.append(f"\n  @DOMAIN ISSUES ({len(domain_issues)}):")
        for item in domain_issues[:20]:
            lines.append(f"    {item['file']}:")
            lines.append(f"      {item['reason']}")
            if item.get('suggestion'):
                lines.append(f"      → {item['suggestion']}")

    # Orphaned references
    orphaned = result['orphaned_refs']
    if orphaned:
        lines.append(f"\n  ORPHANED REFERENCES — target not found ({len(orphaned)}):")
        for item in orphaned:
            lines.append(f"    {item['file']}:")
            lines.append(f"      @DEPENDS mentions \"{item['dep']}\"")
            lines.append(f"      ✗ {item['reason']}")

    # @CRITICAL contradictions
    critical = result['critical_contradictions']
    if critical:
        lines.append(f"\n  @CRITICAL CONTRADICTIONS ({len(critical)}):")
        for item in critical:
            lines.append(f"    {item['file']}:")
            lines.append(f"      Rule: {item['rule']}")
            lines.append(f"      ✗ {item['finding']}")

    # @called-by violations
    called_by = result.get('called_by_violations', [])
    if called_by:
        crit_cv = [v for v in called_by if v.get('severity') == 'CRITICAL']
        warn_cv = [v for v in called_by if v.get('severity') != 'CRITICAL']
        lines.append(f"\n  @CALLED-BY VIOLATIONS ({len(called_by)}):")
        if crit_cv:
            lines.append(f"  ! CRITICAL ({len(crit_cv)}) — declared caller never calls this:")
            for item in crit_cv:
                lines.append(f"    {item['file']}:{item['line']}  {item['func']}()")
                lines.append(f"      @called-by {item['declared_caller']}")
                lines.append(f"      ✗ {item['reason']}")
        if warn_cv:
            lines.append(f"  ~ WARNING ({len(warn_cv)}) — wrong caller:")
            for item in warn_cv:
                lines.append(f"    {item['file']}:{item['line']}  {item['func']}()")
                lines.append(f"      @called-by {item['declared_caller']}")
                lines.append(f"      ✗ {item['reason']}")

    # Summary
    total = summary['total']
    lines.append(f"\n  {'═' * 56}")
    if total == 0:
        lines.append(f"  ALL ANNOTATIONS VALID")
    else:
        parts = []
        if summary['stale']:
            parts.append(f"{summary['stale']} stale")
        if summary['missing']:
            parts.append(f"{summary['missing']} missing")
        if summary['domain_issues']:
            parts.append(f"{summary['domain_issues']} domain issues")
        if summary['orphaned']:
            parts.append(f"{summary['orphaned']} orphaned")
        if summary['critical']:
            parts.append(f"{summary['critical']} contradictions")
        if summary.get('called_by'):
            parts.append(f"{summary['called_by']} @called-by violations")
        lines.append(f"  ISSUES: {', '.join(parts)} ({total} total)")
    lines.append(f"  {'═' * 56}")

    return '\n'.join(lines) + '\n'
