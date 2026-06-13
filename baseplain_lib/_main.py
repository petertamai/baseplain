#!/usr/bin/env python3
"""
Combined TypeScript Parser & Compressor
Parses TS/TSX files and outputs ultra-compressed code maps with .gitignore support
"""

import tree_sitter_typescript as ts_typescript
from tree_sitter import Language, Parser, Node
from pathlib import Path
from typing import List, Dict, Any, Set, Optional
import re
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import sys
import json

# Graph feature imports
from pathlib import Path as _GraphPath
import sys as _graph_sys
_graph_sys.path.insert(0, str(_GraphPath(__file__).parent))
try:
    from baseplain_lib.graph_builder import build_scoped_graph
    from baseplain_lib.graph_output import (
        generate_graph_text,
        write_graph_text,
        write_graph_json,
        write_graph_image,
        format_graph_stdout_summary,
    )
    from baseplain_lib.output_paths import (
        find_output_dir,
        generate_output_basename,
    )
    _GRAPH_AVAILABLE = True
except ImportError as _graph_import_error:
    _GRAPH_AVAILABLE = False
    _graph_import_error_msg = str(_graph_import_error)

# Advanced analysis feature imports
try:
    from baseplain_lib.symbol_table import build_symbol_table, reparse_file
    from baseplain_lib.dead_exports import find_dead_exports, format_dead_exports
    from baseplain_lib.impact_analysis import analyze_impact, format_impact
    from baseplain_lib.trace import trace_variable, format_trace
    from baseplain_lib.call_graph import (
        build_call_graph, format_call_graph,
        build_inbound_jsx_tree, format_inbound_jsx_tree,
    )
    from baseplain_lib.diff_structure import compare_structure, format_diff_structure
    from baseplain_lib.diff_aware import get_changed_files, expand_with_dependents, format_diff_summary
    from baseplain_lib.annotation_query import query_annotations, format_annotation_query
    from baseplain_lib.domain_grouping import group_results, format_grouped_output
    from baseplain_lib.ai_artifacts import extract_ai_artifacts, format_ai_artifacts
    from baseplain_lib.type_flow import trace_type_flow, format_type_flow
    from baseplain_lib.verify_flow import verify_flow, format_verify_flow
    from baseplain_lib.verify_parallel import verify_parallel_calls, format_verify_parallel
    from baseplain_lib.mutations import (
        analyze_mutations, format_mutations,
        discover_mutation_patterns, format_mutation_discovery,
    )
    from baseplain_lib.data_flow import analyze_data_flow, format_data_flow
    from baseplain_lib.validate_annotations import validate_annotations, format_validate_annotations
    from baseplain_lib.boundaries import check_boundaries, init_boundaries, format_boundaries
    from baseplain_lib.ai_pipeline import analyze_ai_pipeline, format_ai_pipeline
    from baseplain_lib.security_audit import (
        security_audit, format_security_audit,
        discover_security_patterns, format_security_discovery,
    )
    from baseplain_lib.tenant_isolation import (
        analyze_tenant_isolation, format_tenant_isolation,
        discover_tenant_auth_patterns, format_tenant_discovery,
    )
    from baseplain_lib.stack_discover import discover_stack, format_stack_discovery
    _ADVANCED_AVAILABLE = True
except ImportError as _adv_import_error:
    _ADVANCED_AVAILABLE = False
    _adv_import_error_msg = str(_adv_import_error)


class CombinedBaseplainper:
    """Combined parser and compressor for TypeScript/TSX files"""

    def __init__(self, max_workers: int = 64):
        # Parser setup
        self.ts_language = Language(ts_typescript.language_typescript())
        self.tsx_language = Language(ts_typescript.language_tsx())
        self.max_workers = max_workers

        # Compressor setup
        self.symbol_map = {
            '/src/': '/',
            '/components/': '/¢/',
            '/lib/': '/£/',
            '/features/': '/ƒ/',
            '/app/': '/α/',
            '/api/': '/β/',
            '/hooks/': '/λ/',
            '/types/': '/τ/',
            '/utils/': '/µ/',
            '/services/': '/§/',
        }

        self.stats = {
            'files': 0,
            'imports': 0,
            'functions': 0,
            'schemas': 0,
            'types': 0,
            'annotated': 0,
        }

        self.base_dir = None

    def load_ignore_patterns(self, directory: Path) -> Set[str]:
        """Load patterns from .gitignore and .aiignore"""
        patterns = set()

        # Load .gitignore
        gitignore_path = directory / '.gitignore'
        if gitignore_path.exists():
            with open(gitignore_path, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        patterns.add(line)

        # Load .aiignore
        aiignore_path = directory / '.aiignore'
        if aiignore_path.exists():
            with open(aiignore_path, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        patterns.add(line)

        # Add common patterns if not already present
        default_patterns = {
            'node_modules/', '.git/', 'dist/', 'build/', '.next/',
            '*.min.js', '*.bundle.js', 'coverage/', '.env*'
        }
        patterns.update(default_patterns)

        return patterns

    def should_ignore(self, path: Path, base_dir: Path, patterns: Set[str]) -> bool:
        """Check if path matches any ignore pattern"""
        try:
            rel_path = path.relative_to(base_dir)
        except ValueError:
            return False

        rel_path_str = str(rel_path)

        for pattern in patterns:
            # Simple pattern matching (can be enhanced with pathspec library)
            if pattern.endswith('/'):
                # Directory pattern
                if rel_path_str.startswith(pattern.rstrip('/')):
                    return True
            elif '*' in pattern:
                # Wildcard pattern
                regex_pattern = pattern.replace('.', r'\.').replace('*', '.*')
                if re.match(regex_pattern, rel_path_str):
                    return True
            else:
                # Exact match or substring
                if pattern in rel_path_str or rel_path_str.startswith(pattern):
                    return True

        return False

    def find_files(self, directory: Path, extensions: List[str],
                   respect_gitignore: bool = True) -> List[Path]:
        """Find all matching files, respecting .gitignore and .aiignore"""
        files = []

        # Load ignore patterns
        ignore_patterns = self.load_ignore_patterns(directory) if respect_gitignore else set()

        # Find all files recursively
        for ext in extensions:
            for file_path in directory.rglob(f'*{ext}'):
                if file_path.is_file():
                    if not respect_gitignore or not self.should_ignore(file_path, directory, ignore_patterns):
                        files.append(file_path)

        return sorted(files)

    def matches_filename_filter(self, file_path: Path, patterns: List[str], use_regex: bool = False) -> bool:
        """Check if filename matches any of the patterns"""
        if not patterns:  # Empty list means no filter
            return True

        filename = file_path.name
        rel_path = str(file_path.relative_to(self.base_dir)) if self.base_dir else str(file_path)

        for pattern in patterns:
            if use_regex:
                # Regex matching
                try:
                    if re.search(pattern, filename) or re.search(pattern, rel_path):
                        return True
                except re.error as e:
                    print(f"⚠️  Invalid regex pattern '{pattern}': {e}", file=sys.stderr)
            else:
                # Simple substring matching
                if pattern in filename or pattern in rel_path:
                    return True

        return False

    # Ordered whitelist of tags to capture
    ANNOTATION_TAGS = ('PATTERN', 'CRITICAL', 'REQUIRE', 'COMPLEX', 'DEPENDS', 'AFFECTS', 'DOMAIN')

    def extract_annotations(self, file_path: Path) -> Dict[str, str]:
        """Extract annotation tags from first JSDoc block in file."""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                # Read only first 80 lines
                head = []
                for i, line in enumerate(f):
                    if i >= 80:
                        break
                    head.append(line)
                text = ''.join(head)
        except Exception:
            return {}

        # Find first JSDoc block /** ... */
        match = re.search(r'/\*\*(.+?)\*/', text, re.DOTALL)
        if not match:
            return {}

        block = match.group(1)

        # Split at ANY @TAG boundary (upper or lowercase), capture only whitelisted
        tag_pattern = re.compile(r'@([A-Z_]+)\b(.*?)(?=@[A-Za-z_]+\b|$)', re.DOTALL)
        annotations = {}
        for m in tag_pattern.finditer(block):
            tag = m.group(1)
            if tag not in self.ANNOTATION_TAGS:
                continue
            value = m.group(2)
            # Strip JSDoc noise: leading *, arrows, quotes, parenthetical qualifiers
            value = re.sub(r'\n\s*\*\s*', ' ', value)  # line continuations with *
            value = re.sub(r'[→"\'`]', '', value)       # unicode arrows and quotes
            value = re.sub(r'->', '', value)             # ASCII arrows
            value = re.sub(r'\*+\s*$', '', value)        # trailing asterisks (JSDoc close)
            value = re.sub(r'\([^)]*\)', '', value)      # parenthetical qualifiers
            value = re.sub(r'\|', ' ', value)            # pipe chars (breaks format)
            value = re.sub(r'\s+', ' ', value).strip()   # collapse whitespace
            # Bug 1 fix: strip leading colon and whitespace
            value = re.sub(r'^:\s*', '', value)
            # Bug 3 fix: truncate at word boundary with ellipsis
            if len(value) > 120:
                value = value[:120]
                last_space = value.rfind(' ')
                if last_space > 80:
                    value = value[:last_space]
                value += '...'
            if value:
                annotations[tag] = value

        return annotations

    def format_annotations(self, annotations: Dict[str, str]) -> str:
        """Format annotations dict into @[TAG:"val",...] string."""
        if not annotations:
            return ''
        parts = []
        for tag in self.ANNOTATION_TAGS:
            if tag in annotations:
                parts.append(f'{tag}:"{annotations[tag]}"')
        return '@[' + ','.join(parts) + ']'

    def matches_content_filter(self, file_path: Path, patterns: List[str], use_regex: bool = False,
                               annotation_text: str = '', content_mode: str = 'OR') -> bool:
        """Check if file content matches patterns.

        content_mode: 'OR' (any pattern matches), 'AND' (all patterns must match)
        """
        if not patterns:  # Empty list means no filter
            return True

        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()

            # Combine file content with annotation text for searching
            searchable = content if not annotation_text else content + '\n' + annotation_text

            def _matches(pattern):
                if use_regex:
                    try:
                        return bool(re.search(pattern, searchable))
                    except re.error as e:
                        print(f"⚠️  Invalid regex pattern '{pattern}': {e}", file=sys.stderr)
                        return False
                else:
                    return pattern in searchable

            if content_mode == 'AND':
                return all(_matches(p) for p in patterns)
            else:  # OR (default)
                return any(_matches(p) for p in patterns)

        except Exception as e:
            print(f"⚠️  Error reading {file_path}: {e}", file=sys.stderr)
            return False

    def _get_node_text(self, node: Node, source_code: bytes) -> str:
        """Extract text from a node"""
        return source_code[node.start_byte:node.end_byte].decode('utf8')

    def _extract_imports(self, root_node: Node, source_code: bytes) -> List[Dict[str, Any]]:
        """Extract all import statements (ES modules + CommonJS require)"""
        imports = []

        def visit_node(node: Node):
            # ES module: import { X } from '...'
            if node.type == 'import_statement':
                import_info = {
                    'raw': self._get_node_text(node, source_code),
                    'from': None,
                    'imports': []
                }

                for child in node.children:
                    if child.type == 'string':
                        from_text = self._get_node_text(child, source_code)
                        import_info['from'] = from_text.strip('"\'')
                    elif child.type == 'import_clause':
                        self._extract_import_names(child, source_code, import_info)

                imports.append(import_info)

            # CommonJS: const X = require('...') / const { X } = require('...')
            elif node.type == 'call_expression' and node.children:
                callee = node.children[0]
                if callee.type == 'identifier' and self._get_node_text(callee, source_code) == 'require':
                    specifier = None
                    for child in node.children:
                        if child.type == 'arguments':
                            for arg in child.children:
                                if arg.type == 'string':
                                    specifier = self._get_node_text(arg, source_code).strip('"\'')
                                    break
                    if specifier:
                        import_info = {
                            'raw': f"require('{specifier}')",
                            'from': specifier,
                            'imports': []
                        }
                        # Walk up to find variable bindings
                        parent = node.parent
                        if parent and parent.type == 'variable_declarator':
                            for pc in parent.children:
                                if pc.type == 'identifier':
                                    import_info['imports'].append(self._get_node_text(pc, source_code))
                                elif pc.type == 'object_pattern':
                                    for pat in pc.children:
                                        if pat.type == 'shorthand_property_identifier_pattern':
                                            import_info['imports'].append(self._get_node_text(pat, source_code))
                                        elif pat.type == 'import_specifier':
                                            for item in pat.children:
                                                if item.type == 'identifier':
                                                    import_info['imports'].append(self._get_node_text(item, source_code))
                        imports.append(import_info)

            for child in node.children:
                visit_node(child)

        visit_node(root_node)
        return imports

    def _extract_import_names(self, import_clause: Node, source_code: bytes, import_info: Dict):
        """Extract imported names from import clause"""
        for child in import_clause.children:
            if child.type == 'identifier':
                import_info['imports'].append(self._get_node_text(child, source_code))
            elif child.type == 'named_imports':
                for subchild in child.children:
                    if subchild.type == 'import_specifier':
                        for item in subchild.children:
                            if item.type == 'identifier':
                                import_info['imports'].append(self._get_node_text(item, source_code))

    def _extract_exports(self, root_node: Node, source_code: bytes) -> List[str]:
        """Extract export statements as strings"""
        exports = []

        def visit_node(node: Node):
            if node.type in ['export_statement', 'export_declaration']:
                exports.append(self._get_node_text(node, source_code))

            for child in node.children:
                visit_node(child)

        visit_node(root_node)
        return exports

    def _extract_functions(self, root_node: Node, source_code: bytes) -> List[str]:
        """Extract function names"""
        functions = []

        def visit_node(node: Node):
            if node.type in ['function_declaration', 'arrow_function']:
                for child in node.children:
                    if child.type == 'identifier':
                        func_name = self._get_node_text(child, source_code)
                        functions.append(func_name)
                        break

            for child in node.children:
                visit_node(child)

        visit_node(root_node)
        return functions

    def parse_file(self, file_path: Path) -> Dict[str, Any]:
        """Parse a single TypeScript/TSX file"""
        # Create parser for this thread
        parser = Parser(
            self.tsx_language if file_path.suffix in ['.tsx', '.jsx'] else self.ts_language
        )

        # Read file content
        with open(file_path, 'rb') as f:
            source_code = f.read()

        # Parse the code
        tree = parser.parse(source_code)
        root_node = tree.root_node

        # Extract information
        result = {
            'file': str(file_path),
            'imports': self._extract_imports(root_node, source_code),
            'exports': self._extract_exports(root_node, source_code),
            'functions': self._extract_functions(root_node, source_code),
        }

        return result

    def compress_path(self, path: str) -> str:
        """Compress file paths using symbols"""
        # Make relative to base_dir
        try:
            rel_path = Path(path).relative_to(self.base_dir)
            compressed = str(rel_path)
        except ValueError:
            compressed = path

        # Apply symbol compression
        for pattern, symbol in self.symbol_map.items():
            compressed = compressed.replace(pattern, symbol)

        return compressed

    def compress_import(self, imp: str) -> str:
        """Compress import statements"""
        # Normalize whitespace - replace all whitespace (including newlines) with single spaces
        imp = ' '.join(imp.split())

        patterns = [
            (r"import\s+\{([^}]+)\}\s+from\s+['\"]([^'\"]+)['\"]",
             lambda m: f"{{{','.join([x.strip() for x in m.group(1).split(',') if x.strip()])}}}<{self.compress_path(m.group(2))}"),
            (r"import\s+\*\s+as\s+(\w+)\s+from\s+['\"]([^'\"]+)['\"]",
             lambda m: f"*{m.group(1)}<{self.compress_path(m.group(2))}"),
            (r"import\s+(\w+)\s+from\s+['\"]([^'\"]+)['\"]",
             lambda m: f"{m.group(1)}<{self.compress_path(m.group(2))}"),
            (r"import\s+type\s+\{([^}]+)\}\s+from\s+['\"]([^'\"]+)['\"]",
             lambda m: f"τ{{{','.join([x.strip() for x in m.group(1).split(',') if x.strip()])}}}<{self.compress_path(m.group(2))}"),
        ]

        for pattern, formatter in patterns:
            match = re.search(pattern, imp)
            if match:
                return formatter(match)

        return imp

    def extract_schemas(self, exports: List[str]) -> List[str]:
        """Extract Zod schema names"""
        schemas = []
        for line in exports:
            match = re.search(r'export const (\w+Schema)\s*=', line)
            if match:
                schemas.append(match.group(1))
                self.stats['schemas'] += 1
        return schemas

    def extract_types(self, exports: List[str]) -> List[str]:
        """Extract type exports"""
        types = []
        for line in exports:
            match = re.search(r'export type (\w+)', line)
            if match:
                types.append(match.group(1))
                self.stats['types'] += 1
        return types

    def get_content(self, file_data: Dict) -> str:
        """Get compressed content representation"""
        exports = file_data.get('exports', [])
        functions = file_data.get('functions', [])

        # Priority: schemas > types > functions
        schemas = self.extract_schemas(exports)
        if schemas:
            return f"s[{','.join(schemas)}]"

        types = self.extract_types(exports)
        if len(types) > 2:
            return f"t[{','.join(types)}]"

        if functions:
            self.stats['functions'] += len(functions)
            return f"m[{','.join(functions)}]"

        return ""

    def create_header(self, stats: Dict, annotations: bool = False,
                      verbose: bool = False) -> str:
        """Create header for baseplain output. Minimal by default, full with verbose=True."""
        if verbose:
            return self._create_verbose_header(stats, annotations)
        return self._create_minimal_header(stats, annotations)

    def _create_minimal_header(self, stats: Dict, annotations: bool = False) -> str:
        """Compact header: name, legend, stats. ~8 lines."""
        annotated_line = f"  Annotated: {stats['annotated']}" if annotations else ''
        return f"""BASEPLAIN v2 | path | imports | content
Paths: / =src  /¢/ =components  /£/ =lib  /ƒ/ =features  /α/ =app  /β/ =api  /λ/ =hooks  /τ/ =types  /µ/ =utils  /§/ =services
Content: s[] schemas  t[] types  m[] methods  c[] consts  @[] annotations
Files: {stats['files']}  Imports: {stats['imports']}  Functions: {stats['functions']}  Schemas: {stats['schemas']}  Types: {stats['types']}{annotated_line}

"""

    def _create_verbose_header(self, stats: Dict, annotations: bool = False) -> str:
        """Full header with explanations, format spec, and worked examples."""
        header = """╔═══════════════════════════════════════════════════════════════════════════════╗
║                   COMPRESSED CODE MAP v2 - READ THIS FIRST                    ║
╚═══════════════════════════════════════════════════════════════════════════════╝

⚠️  IMPORTANT: This is NOT executable code - it's a COMPRESSED REFERENCE MAP

📋 PURPOSE:
   This document provides a compressed overview of a codebase structure to help you
   understand relationships between files, imports, and exports WITHOUT loading the
   entire codebase. Think of it as a "table of contents" or "index".

🔧 ULTRA-COMPACT FORMAT:

   Each file is ONE LINE with pipe-separated sections:

   path | imports | content

   Example:
   lib/email/services.ts | {{z}}<zod {{render}}<./renderer | m[send,queue,process]

   Means:
   - File: lib/email/services.ts
   - Imports: z from zod, render from ./renderer
   - Exports: 3 methods (send, queue, process)

🔍 PATH COMPRESSION (Symbols replace common paths):
   /          = /src/
   /¢/        = /components/
   /£/        = /lib/
   /ƒ/        = /features/
   /α/        = /app/
   /β/        = /api/
   /λ/        = /hooks/
   /τ/        = /types/
   /µ/        = /utils/
   /§/        = /services/

📦 CONTENT TYPES (SHORT CODES):
   s[...]  = Zod schemas (validation schemas)
   t[...]  = TypeScript type definitions
   m[...]  = Methods/Functions (exported functions)
   c[...]  = Constants (exported consts)
   e[...]  = General exports
   @[...]  = Annotation tags from file-level JSDoc:
              PATTERN (what file does) | CRITICAL (inviolable rule) |
              REQUIRE (consumer obligations) | COMPLEX (subtle logic) |
              DEPENDS (reads from) | AFFECTS (read by) | DOMAIN (business area)

📊 STATISTICS:
   Total Files:       {files}
   Total Imports:     {imports}
   Functions/Methods: {functions}
   Schemas Found:     {schemas}
   Type Definitions:  {types}{annotated_line}

🎯 HOW TO USE:
   ✅ Each line = one complete file entry
   ✅ Search for imports: look for <package-name
   ✅ Find functions: search for m[functionName
   ✅ Locate schemas: search for s[schemaName

💡 EXAMPLES:
   lib/auth/client.ts | {{useUser}}<react {{auth}}<./index | m[login,logout]
   Means: auth/client.ts imports useUser from react and auth from ./index, exports login and logout

   lib/db/schemas.ts | {{z}}<zod | s[userSchema,postSchema]
   Means: db/schemas.ts imports z from zod, defines 2 Zod schemas

═══════════════════════════════════════════════════════════════════════════════

""".format(
            files=stats['files'],
            imports=stats['imports'],
            functions=stats['functions'],
            schemas=stats['schemas'],
            types=stats['types'],
            annotated_line=f"\n   Annotated Files:  {stats['annotated']}" if annotations else ''
        )
        return header

    def _generate_graph(self, matched_results, all_results, annotation_map,
                        filter_config, depth, direction, image_depth=1):
        """Build and write the scoped dependency graph. Returns graph text for stdout."""
        from baseplain_lib.graph_builder import build_scoped_graph
        from baseplain_lib.graph_output import (
            generate_graph_text, write_graph_text, write_graph_json,
            write_graph_image, format_graph_stdout_summary,
        )
        from baseplain_lib.output_paths import (
            find_output_dir, generate_output_basename,
        )

        # Find output location - caller's CWD, not the scan dir
        output_dir = find_output_dir()
        basename = generate_output_basename(
            scan_dir=self.base_dir,
            filter_config=filter_config,
            depth=depth,
            direction=direction,
        )

        # Build the graph from parsed data
        # matched_results = root set (what the filter selected)
        # all_results = full codebase parse (for reverse index + expansion)
        graph = build_scoped_graph(
            matched_results=matched_results,
            all_results=all_results,
            annotation_map=annotation_map,
            scan_root=self.base_dir,
            depth=depth,
            direction=direction,
        )

        # Generate the text summary (used for both file output and stdout)
        graph_text = generate_graph_text(graph, basename, depth, direction)

        # Write three file outputs
        txt_path = output_dir / f"{basename}.txt"
        json_path = output_dir / f"{basename}.json"
        png_path = output_dir / f"{basename}.png"

        write_graph_text(graph, txt_path, basename, depth, direction)
        write_graph_json(graph, json_path, basename, depth, direction, scan_root=self.base_dir)
        if image_depth is not None:
            write_graph_image(graph, png_path, basename, depth, direction,
                              image_depth=image_depth)

        # Brief summary to stderr
        summary = format_graph_stdout_summary(graph, basename, depth, direction, output_dir)
        print(summary, file=sys.stderr)

        # Return the text for inclusion in stdout output
        return graph_text

    def process_directory(self, directory: str, extensions: List[str] = None,
                         respect_gitignore: bool = True,
                         filter_config: Optional[Dict[str, Any]] = None,
                         annotations: bool = False,
                         verbose_header: bool = False) -> str:
        """Main processing pipeline: parse → compress → format"""
        if extensions is None:
            extensions = ['.ts', '.tsx', '.jsx']

        if filter_config is None:
            filter_config = {'filename': [], 'content': [], 'regex': False}

        dir_path = Path(directory).resolve()
        self.base_dir = dir_path

        if not dir_path.exists():
            raise ValueError(f"Directory not found: {directory}")

        graph_enabled = not getattr(self, '_no_graph', False) and _GRAPH_AVAILABLE
        has_filter = bool(filter_config['filename'] or filter_config['content'])

        # Find ALL files in the tree (respecting gitignore)
        print(f"🔍 Scanning {dir_path}...", file=sys.stderr)
        all_files = self.find_files(dir_path, extensions, respect_gitignore)

        # Determine which files to parse:
        # - If graph is enabled and a filter is active, parse EVERYTHING so the
        #   graph's reverse-import index covers the full codebase. The filter
        #   only selects the root set for graph expansion, not the parse boundary.
        # - If graph is disabled or no filter, parse only the filtered set
        #   (identical to pre-graph behaviour).
        if graph_enabled and has_filter:
            files_to_parse = all_files
            # Apply filename filter to identify the matched subset
            if filter_config['filename']:
                matched_files = set(
                    str(f) for f in all_files
                    if self.matches_filename_filter(f, filter_config['filename'], filter_config['regex'])
                )
            else:
                matched_files = set(str(f) for f in all_files)
        else:
            # No graph or no filter: filter first, parse only matched (original behaviour)
            if filter_config['filename']:
                files_to_parse = [f for f in all_files if self.matches_filename_filter(
                    f, filter_config['filename'], filter_config['regex']
                )]
            else:
                files_to_parse = all_files
            matched_files = None  # not used when graph disabled

        print(f"📖 Found {len(files_to_parse)} files to parse", file=sys.stderr)

        # Extract annotations (before parallel parse, lightweight)
        annotation_map = {}
        if annotations:
            for file in files_to_parse:
                ann = self.extract_annotations(file)
                if ann:
                    annotation_map[str(file)] = ann

        # Parse files in parallel
        all_parsed = []
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_file = {
                executor.submit(self.parse_file, file): file
                for file in files_to_parse
            }

            for future in as_completed(future_to_file):
                file = future_to_file[future]
                try:
                    result = future.result()
                    all_parsed.append(result)
                except Exception as e:
                    print(f"✗ Error parsing {file}: {e}", file=sys.stderr)

        # Sort all parsed results by file path
        all_parsed.sort(key=lambda x: x['file'])

        # Separate matched results from the full set for baseplain output.
        # When graph is enabled with a filter, matched_files identifies the root set.
        # When graph is disabled, all_parsed IS the matched set (pre-filtered).
        if matched_files is not None:
            # Graph mode with filter: split into matched vs all
            matched_parsed_pre_content = [r for r in all_parsed if r['file'] in matched_files]
        else:
            matched_parsed_pre_content = all_parsed

        # Apply content filter to the matched set (baseplain output only shows these)
        results = []
        for result in matched_parsed_pre_content:
            file = Path(result['file'])
            if filter_config['content']:
                ann_text = self.format_annotations(annotation_map.get(str(file), {}))
                if self.matches_content_filter(file, filter_config['content'],
                                               filter_config['regex'], ann_text,
                                               filter_config.get('content_mode', 'OR')):
                    results.append(result)
                    self.stats['files'] += 1
            else:
                results.append(result)
                self.stats['files'] += 1

        # Compress and format (baseplain output - uses matched/filtered results only)
        compressed_lines = []

        for file_data in results:
            # Compress path
            compressed_path = self.compress_path(file_data['file'])

            # Compress imports
            imports = file_data.get('imports', [])
            if imports:
                self.stats['imports'] += len(imports)
                compressed_imports = ' '.join(
                    self.compress_import(imp['raw']) for imp in imports
                )
            else:
                compressed_imports = ''

            # Get compressed content
            content = self.get_content(file_data)

            # Get annotation block if flag is on
            ann_str = ''
            if annotations:
                ann = annotation_map.get(file_data['file'], {})
                if ann:
                    ann_str = self.format_annotations(ann)
                    self.stats['annotated'] += 1

            # Build line parts
            parts = [compressed_path]
            if compressed_imports or content or ann_str:
                parts.append(compressed_imports if compressed_imports else '')
            if content or ann_str:
                parts.append(content if content else '')
            if ann_str:
                parts.append(ann_str)

            # Trim trailing empty sections
            while parts and parts[-1] == '':
                parts.pop()

            compressed_lines.append(' | '.join(parts))

        # Store data for advanced analysis features
        self._all_parsed = all_parsed
        self._results = results
        self._annotation_map = annotation_map
        self._compressed_lines = compressed_lines

        # Create output
        header = self.create_header(self.stats, annotations=annotations,
                                     verbose=verbose_header)
        output = header + '\n'.join(compressed_lines)

        # === Graph generation (opt-out via --no-graph) ===
        if graph_enabled and results:
            try:
                graph_text = self._generate_graph(
                    matched_results=results,
                    all_results=all_parsed,
                    annotation_map=annotation_map,
                    filter_config=filter_config,
                    depth=getattr(self, '_graph_depth', 2),
                    direction=getattr(self, '_graph_direction', 'both'),
                    image_depth=getattr(self, '_graph_image_depth', 1),
                )
                if graph_text:
                    output += '\n\n' + graph_text
            except Exception as e:
                print(f"Graph generation failed: {e}", file=sys.stderr)
                # Graph failure must never break the baseplain output
        elif not getattr(self, '_no_graph', False) and not _GRAPH_AVAILABLE:
            print(f"Graph feature unavailable: {_graph_import_error_msg}", file=sys.stderr)
            print(f"   Install with: pip install networkx matplotlib", file=sys.stderr)

        return output


def main():
    parser = argparse.ArgumentParser(
        description='Parse and compress TypeScript/TSX code maps',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s .                             # Scan current directory, output to stdout
  %(prog)s . -o map.txt                  # Current directory, save to file
  %(prog)s /path/to/project              # Scan specific directory
  %(prog)s /path/to/project -o map.txt   # Specific directory, save to file
  %(prog)s -e .ts .tsx .jsx .js          # Custom extensions
  %(prog)s --no-gitignore                # Don't respect .gitignore
  %(prog)s -w 32                         # Use 32 worker threads

Filtering:
  %(prog)s --filter-filename '["auth","user"]'           # Files with "auth" or "user" in name
  %(prog)s --filter-content '["prisma","database"]'      # Files containing "prisma" or "database"
  %(prog)s --filter-filename '["auth"]' --regex          # Regex: files matching "auth" pattern
  %(prog)s --filter '{"filename":["auth.*\\\\.tsx?$"],"regex":true}'   # Complex filter (regex)
  %(prog)s --filter '{"filename":["auth"],"content":["prisma"]}'      # Both filename and content
        """
    )

    parser.add_argument(
        'directory',
        nargs='?',
        default=None,
        help='Directory to scan and parse (required; use "." for the current directory)'
    )

    parser.add_argument(
        '-o', '--output',
        help='Output file (default: print to stdout)',
        default=None
    )

    parser.add_argument(
        '-e', '--extensions',
        nargs='+',
        default=['.ts', '.tsx', '.jsx'],
        help='File extensions to parse (default: .ts .tsx .jsx)'
    )

    parser.add_argument(
        '--no-gitignore',
        action='store_true',
        help='Do not respect .gitignore and .aiignore patterns'
    )

    parser.add_argument(
        '-w', '--workers',
        type=int,
        default=None,
        help='Number of worker threads (default: min(32, CPU count))'
    )

    parser.add_argument(
        '--filter',
        type=str,
        help='JSON filter config: {"filename":["pattern1"],"content":["pattern2"],"regex":true}'
    )

    parser.add_argument(
        '--filter-filename',
        type=str,
        help='JSON array of filename patterns: ["auth","user"]'
    )

    parser.add_argument(
        '--filter-content',
        type=str,
        help='JSON array of content patterns: ["prisma","database"]'
    )

    parser.add_argument(
        '--regex',
        action='store_true',
        help='Treat filter patterns as regular expressions'
    )

    parser.add_argument(
        '--content-mode',
        type=str,
        choices=['OR', 'AND'],
        default='OR',
        help='Content filter logic: OR (any pattern matches, default) or AND (all patterns must match)'
    )

    parser.add_argument(
        '--no-annotations',
        action='store_true',
        help='Disable extraction of @PATTERN, @CRITICAL, @DEPENDS, @DOMAIN tags from file-level JSDoc blocks'
    )

    parser.add_argument(
        '--verbose-header',
        action='store_true',
        help='Print the full verbose header with format explanations and examples. '
             'Default is a compact 4-line header.'
    )

    parser.add_argument(
        '--light',
        action='store_true',
        help='Skip graph generation and verbose header - use for targeted file queries.'
    )

    parser.add_argument(
        '--no-graph',
        action='store_true',
        help='Disable the scoped dependency graph (on by default). '
             'With --no-graph, behaviour is identical to pre-graph versions.'
    )

    parser.add_argument(
        '--graph-depth',
        type=int,
        default=2,
        help='Expansion depth for the dependency graph, in hops from matched files. '
             'Default: 2. Hard cap: 4 (higher values are clamped).'
    )

    parser.add_argument(
        '--graph-image-depth',
        type=int,
        default=None,
        help='Generate a PNG and set max distance from matched files rendered. '
             'PNG is only generated when this flag is provided. '
             'Text and JSON use the full --graph-depth.'
    )

    parser.add_argument(
        '--graph-direction',
        type=str,
        choices=['both', 'out', 'in'],
        default='both',
        help='Direction of graph expansion. '
             '"out" = what matched files depend on. '
             '"in" = what depends on matched files. '
             '"both" = both directions (default).'
    )

    # ── Advanced analysis flags ──────────────────────────────────
    analysis_group = parser.add_argument_group('Advanced Analysis')

    analysis_group.add_argument(
        '--dead-exports',
        action='store_true',
        help='Find exports that nothing imports anywhere in the codebase'
    )

    analysis_group.add_argument(
        '--dead-exports-ignore',
        type=str,
        default=None,
        metavar='PATTERNS',
        help='Comma-separated path patterns to exclude from dead export reporting '
             '(e.g., "_prototypes,__tests__,stories")'
    )

    analysis_group.add_argument(
        '--impact',
        type=str,
        default=None,
        metavar='EXPORT_NAME',
        help='Impact analysis: find all call sites of a specific export'
    )

    analysis_group.add_argument(
        '--from',
        type=str,
        default=None,
        dest='impact_from',
        metavar='FILE_PATH',
        help='File containing the export for --impact (relative to scan root)'
    )

    analysis_group.add_argument(
        '--trace',
        type=str,
        default=None,
        metavar='VARIABLE',
        help='Trace a variable through the codebase: definitions, imports, calls, assignments'
    )

    analysis_group.add_argument(
        '--call-graph',
        type=str,
        default=None,
        metavar='FUNCTION',
        help='Build a call tree from a function'
    )

    analysis_group.add_argument(
        '--file',
        type=str,
        default=None,
        dest='call_graph_file',
        metavar='FILE_PATH',
        help='File containing the function for --call-graph (relative to scan root)'
    )

    analysis_group.add_argument(
        '--call-depth',
        type=int,
        default=3,
        help='Max depth for --call-graph (default: 3)'
    )

    analysis_group.add_argument(
        '--diff-structure',
        nargs='+',
        default=None,
        metavar='FILE',
        help='Compare 2-3 files structurally to find shared patterns and divergences'
    )

    analysis_group.add_argument(
        '--since',
        type=str,
        default=None,
        metavar='REV',
        help='Diff-aware mode: show only files changed since REV (e.g., HEAD~5, main) + dependents'
    )

    analysis_group.add_argument(
        '--no-dependents',
        action='store_true',
        help='With --since: don\'t expand to include files that import changed files'
    )

    analysis_group.add_argument(
        '--query-annotations',
        type=str,
        default=None,
        metavar='TAG',
        help='Query annotations by tag name (e.g., CRITICAL, DEPENDS, PATTERN)'
    )

    analysis_group.add_argument(
        '--annotation-value',
        type=str,
        default=None,
        metavar='PATTERN',
        help='Filter annotation values by substring (combine with --query-annotations)'
    )

    analysis_group.add_argument(
        '--group-by',
        type=str,
        choices=['domain', 'directory'],
        default=None,
        help='Group output by @DOMAIN annotation or top-level directory'
    )

    analysis_group.add_argument(
        '--ai-artifacts',
        action='store_true',
        help='Extract AI-related artifacts: prompts, tool declarations, tool overlap'
    )

    analysis_group.add_argument(
        '--type-flow',
        type=str,
        default=None,
        metavar='TYPE_NAME',
        help='Track a type through the codebase: definitions, annotations, casts, safety gaps'
    )

    analysis_group.add_argument(
        '--verify-flow',
        type=str,
        default=None,
        metavar='JSON_ARRAY',
        help='Verify function call reachability: JSON array of function names expected '
             'in the call tree from --from-function. Requires --from-function and --file.'
    )

    analysis_group.add_argument(
        '--verify-parallel',
        type=str,
        default=None,
        metavar='JSON_ARRAY',
        help='Verify concurrent execution: JSON array of function names that must all be '
             'called inside Promise.all (not as standalone awaits). '
             'Requires --from-function and --file.'
    )

    analysis_group.add_argument(
        '--from-function',
        type=str,
        default=None,
        metavar='FUNCTION',
        help='Entry point function for --verify-flow and --verify-parallel'
    )

    analysis_group.add_argument(
        '--mutations',
        type=str,
        default=None,
        metavar='FUNCTION',
        help='Analyze what a function mutates: state changes, DB writes, API calls, cache invalidation. '
             'Requires --file.'
    )

    analysis_group.add_argument(
        '--mutations-depth',
        type=int,
        default=2,
        help='How many levels of called functions to follow for --mutations (default: 2)'
    )

    analysis_group.add_argument(
        '--mutations-discover',
        action='store_true',
        default=False,
        help='Discover cache client aliases, DB wrappers, queue instances, event emitters, '
             'and state methods for .baseplain/stack.json',
    )

    analysis_group.add_argument(
        '--data-flow',
        type=str,
        default=None,
        metavar='VARIABLE',
        help='Track how a variable flows through a function: transforms, validations, sinks. '
             'Requires --from-function and --file.'
    )

    analysis_group.add_argument(
        '--data-flow-depth',
        type=str,
        choices=['single', 'cross-file'],
        default='single',
        help='Data flow depth: "single" (within function only) or "cross-file" (follow into API routes)'
    )

    analysis_group.add_argument(
        '--validate-annotations',
        nargs='?',
        const='all',
        default=None,
        metavar='CHECK',
        help='Validate annotations match code. Checks: all (default), depends, domain, critical, orphaned'
    )

    analysis_group.add_argument(
        '--check-boundaries',
        action='store_true',
        help='Check architecture boundary rules from .baseplain/boundaries.yaml'
    )

    analysis_group.add_argument(
        '--rule',
        type=str,
        default=None,
        metavar='NAME',
        help='With --check-boundaries: only check rules whose name contains this string'
    )

    analysis_group.add_argument(
        '--init-boundaries',
        action='store_true',
        help='Generate a starter .baseplain/boundaries.yaml from current @DOMAIN import patterns'
    )

    analysis_group.add_argument(
        '--ai-pipeline',
        type=str,
        default=None,
        metavar='PROMPT_ID',
        help='Show full AI pipeline: prompt config → tools → executors → side effects. '
             'Use "all" for overview of all pipelines.'
    )

    analysis_group.add_argument(
        '--security-audit',
        nargs='?',
        const='all',
        default=None,
        metavar='SCOPE',
        help='Security audit: trace untrusted inputs to sinks. Scope: all (default), api, ai'
    )

    analysis_group.add_argument(
        '--critical-only',
        action='store_true',
        help='With --security-audit: only show critical issues'
    )

    analysis_group.add_argument(
        '--security-discover',
        action='store_true',
        default=False,
        help='Discover custom validators, auth guards, safe sinks, trusted sources for .baseplain/security.yaml',
    )
    analysis_group.add_argument(
        '--security-config',
        type=str,
        default=None,
        metavar='PATH',
        help='Path to security.yaml config (default: .baseplain/security.yaml)',
    )

    analysis_group.add_argument(
        '--stack-discover',
        action='store_true',
        default=False,
        help='Detect full project stack (framework, ORM, validation, ecosystem) '
             'from package.json + config files. Generates .baseplain/stack.json candidate.',
    )
    analysis_group.add_argument(
        '--write',
        action='store_true',
        default=False,
        help='With --stack-discover: write generated stack.json directly to .baseplain/stack.json',
    )

    analysis_group.add_argument(
        '--tenant-isolation',
        action='store_true',
        default=False,
        help='Check route handlers for IDOR/tenant isolation bugs',
    )
    analysis_group.add_argument(
        '--tenant-discover',
        action='store_true',
        default=False,
        help='Discover local auth wrapper functions missing from .baseplain/tenant.yaml',
    )
    analysis_group.add_argument(
        '--tenant-config',
        type=str,
        default=None,
        metavar='PATH',
        help='Path to tenant.yaml config (default: .baseplain/tenant.yaml)',
    )

    parser.add_argument(
        '--fail-on',
        choices=['critical', 'warning', 'never'],
        default='never',
        help='Exit with code 1 when findings at or above this level exist. '
             'Counted: security-audit + tenant-isolation criticals/warnings, '
             'boundary violations (critical), dead exports (warning). '
             'Default: never.',
    )
    parser.add_argument(
        '--debug',
        action='store_true',
        default=False,
        help='Print full tracebacks on errors (default: one-line message).',
    )
    parser.add_argument(
        '--json',
        action='store_true',
        default=False,
        help='Emit analysis results as structured JSON (schema_version 1) '
             'instead of formatted text. Combine with -o to write to a file.',
    )
    parser.add_argument(
        '--full',
        action='store_true',
        default=False,
        help='Disable the stdout digest budget and print the complete report.',
    )
    parser.add_argument(
        '--stdout-budget',
        type=int,
        default=300,
        metavar='LINES',
        help='Max lines printed to stdout before the report is trimmed with an '
             'explicit omission marker (full report always saved to '
             '.baseplain/reports/). 0 = unlimited. Default: 300. '
             'Never applies to --json or -o output.',
    )

    args = parser.parse_args()

    # No target given → show a short, safe hint instead of silently scanning
    # the current directory (which in $HOME or / means scanning the whole disk).
    if args.directory is None:
        print("baseplain: no target directory given.\n", file=sys.stderr)
        print("Usage:  baseplain <directory> [options]\n", file=sys.stderr)
        print("  baseplain .                 scan the current directory", file=sys.stderr)
        print("  baseplain ./src --light     scan ./src, compact output", file=sys.stderr)
        print("  baseplain ./src --trace foo  where is symbol 'foo' used", file=sys.stderr)
        print("  baseplain --help            full options", file=sys.stderr)
        sys.exit(1)

    # ── Pre-scan validation: fail fast BEFORE the expensive parse ──────────
    # Every flag dependency/conflict errors out here (exit 2, usage shown).
    # Nothing below this block may silently ignore a flag the user passed.
    if not Path(args.directory).is_dir():
        parser.error(f"directory not found: {args.directory}")

    if args.workers is None:
        import os as _os
        args.workers = min(32, _os.cpu_count() or 8)
    if args.workers < 1:
        parser.error("--workers must be >= 1")
    if args.call_depth < 1:
        parser.error("--call-depth must be >= 1")
    if args.mutations_depth < 1:
        parser.error("--mutations-depth must be >= 1")
    if args.graph_depth < 1:
        parser.error("--graph-depth must be >= 1")

    if args.impact and not args.impact_from:
        parser.error("--impact requires --from FILE_PATH")
    if args.call_graph and not args.call_graph_file:
        parser.error("--call-graph requires --file FILE_PATH")
    if args.mutations and not args.call_graph_file:
        parser.error("--mutations requires --file FILE_PATH")
    if args.data_flow and (not args.from_function or not args.call_graph_file):
        parser.error("--data-flow requires --from-function and --file")
    if args.verify_flow and (not args.from_function or not args.call_graph_file):
        parser.error("--verify-flow requires --from-function and --file")
    if args.verify_parallel and (not args.from_function or not args.call_graph_file):
        parser.error("--verify-parallel requires --from-function and --file")
    if args.annotation_value and not args.query_annotations:
        parser.error("--annotation-value requires --query-annotations")
    if args.rule and not args.check_boundaries:
        parser.error("--rule requires --check-boundaries")
    if args.critical_only and not args.security_audit:
        parser.error("--critical-only requires --security-audit")
    if args.dead_exports_ignore and not args.dead_exports:
        parser.error("--dead-exports-ignore requires --dead-exports")
    if args.no_dependents and not args.since:
        parser.error("--no-dependents requires --since")
    if args.write and not args.stack_discover:
        parser.error("--write requires --stack-discover")
    if args.regex and not (args.filter or args.filter_filename or args.filter_content):
        parser.error("--regex requires --filter, --filter-filename or --filter-content")
    if args.content_mode != 'OR' and not (args.filter_content or args.filter):
        parser.error("--content-mode AND requires --filter-content (or --filter)")
    if args.filter and (args.filter_filename or args.filter_content):
        parser.error("--filter conflicts with --filter-filename/--filter-content; use one or the other")
    if args.diff_structure and not (2 <= len(args.diff_structure) <= 3):
        parser.error("--diff-structure requires exactly 2 or 3 files")

    _file_consumers = (args.call_graph, args.mutations, args.data_flow,
                       args.verify_flow, args.verify_parallel, args.trace)
    if args.call_graph_file and not any(_file_consumers):
        parser.error("--file is only used with --call-graph/--mutations/--data-flow/"
                     "--verify-flow/--verify-parallel/--trace")
    if args.from_function and not (args.data_flow or args.verify_flow or args.verify_parallel):
        parser.error("--from-function is only used with --data-flow/--verify-flow/--verify-parallel")

    # JSON array flags: parse + shape-check now, not after an 8-second scan
    for _flag, _val in (('--verify-flow', args.verify_flow),
                        ('--verify-parallel', args.verify_parallel)):
        if _val:
            try:
                _steps = json.loads(_val)
            except json.JSONDecodeError as e:
                parser.error(f"{_flag} must be a valid JSON array: {e}")
            if not isinstance(_steps, list) or not _steps:
                parser.error(f"{_flag} must be a non-empty JSON array of function names")
            if not all(isinstance(s, str) and s for s in _steps):
                parser.error(f"{_flag} array must contain only non-empty strings")

    # Referenced paths must exist before we pay for the scan
    _scan_root_early = Path(args.directory).resolve()
    if args.call_graph_file and not (_scan_root_early / args.call_graph_file).is_file():
        parser.error(f"--file path not found under scan root: {args.call_graph_file}")
    if args.impact_from and not (_scan_root_early / args.impact_from).is_file():
        parser.error(f"--from path not found under scan root: {args.impact_from}")
    if args.diff_structure:
        for _rel in args.diff_structure:
            if not (_scan_root_early / _rel).is_file():
                parser.error(f"--diff-structure file not found under scan root: {_rel}")

    # Graph flags are no-ops with --light — say so instead of silently ignoring
    if args.light and (args.graph_depth != 2 or args.graph_image_depth is not None):
        print("  ⚠ --light disables the dependency graph; "
              "--graph-depth/--graph-image-depth have no effect", file=sys.stderr)

    # Parse filter config
    filter_config = {
        'filename': [],
        'content': [],
        'regex': args.regex,
        'content_mode': args.content_mode,
    }

    # Priority: --filter overrides individual flags
    if args.filter:
        try:
            filter_json = json.loads(args.filter)
            filter_config['filename'] = filter_json.get('filename', [])
            filter_config['content'] = filter_json.get('content', [])
            filter_config['regex'] = filter_json.get('regex', args.regex)
            filter_config['content_mode'] = filter_json.get('contentMode', args.content_mode)
        except json.JSONDecodeError as e:
            print(f"❌ Error parsing --filter JSON: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        # Use individual flags
        if args.filter_filename:
            try:
                filter_config['filename'] = json.loads(args.filter_filename)
            except json.JSONDecodeError as e:
                print(f"❌ Error parsing --filter-filename JSON: {e}", file=sys.stderr)
                sys.exit(1)

        if args.filter_content:
            try:
                filter_config['content'] = json.loads(args.filter_content)
            except json.JSONDecodeError as e:
                print(f"❌ Error parsing --filter-content JSON: {e}", file=sys.stderr)
                sys.exit(1)

    # Validate filter config
    if not isinstance(filter_config['filename'], list):
        print(f"❌ Error: filename filter must be an array", file=sys.stderr)
        sys.exit(1)

    if not isinstance(filter_config['content'], list):
        print(f"❌ Error: content filter must be an array", file=sys.stderr)
        sys.exit(1)

    # Clamp graph depth
    graph_depth = max(1, min(4, args.graph_depth))
    if args.graph_depth > 4:
        print(f"Graph depth {args.graph_depth} exceeds cap of 4, clamping to 4", file=sys.stderr)

    # Image depth: None means no PNG, otherwise clamp to [0, graph_depth]
    if args.graph_image_depth is not None:
        graph_image_depth = max(0, min(args.graph_image_depth, graph_depth))
    else:
        graph_image_depth = None

    # --light is a shortcut for --no-graph
    no_graph = args.no_graph or args.light

    mapper = CombinedBaseplainper(max_workers=args.workers)
    mapper._no_graph = no_graph
    mapper._graph_depth = graph_depth
    mapper._graph_image_depth = graph_image_depth
    mapper._graph_direction = args.graph_direction

    # Check if any advanced feature is requested
    needs_advanced = any([
        args.dead_exports, args.impact, args.trace, args.call_graph,
        args.diff_structure, args.since, args.query_annotations,
        args.group_by, args.ai_artifacts, args.type_flow,
        args.verify_flow, args.verify_parallel, args.mutations, args.data_flow,
        args.validate_annotations, args.check_boundaries,
        args.init_boundaries, args.ai_pipeline,
        args.security_audit,
        args.security_discover,
        args.mutations_discover,
        args.stack_discover,
        args.tenant_isolation,
        args.tenant_discover,
    ])

    if needs_advanced and not _ADVANCED_AVAILABLE:
        print(f"❌ Advanced analysis features unavailable: {_adv_import_error_msg}",
              file=sys.stderr)
        sys.exit(1)

    # Handle --since pre-filter: inject changed files as filename filter
    diff_summary_line = None
    if args.since and _ADVANCED_AVAILABLE:
        scan_root = Path(args.directory).resolve()
        changed = get_changed_files(scan_root, args.since, args.extensions)
        if changed:
            # Use relative paths as filename patterns
            changed_rel = [str(f.relative_to(scan_root)) for f in changed]
            # Merge with existing filename filter (AND semantics)
            if filter_config['filename']:
                # Both must match: existing filter AND changed files
                filter_config['filename'] = [
                    p for p in changed_rel
                    if any(ep in p for ep in filter_config['filename'])
                ]
            else:
                filter_config['filename'] = changed_rel
            diff_summary_line = f"diff-aware: {args.since}, {len(changed)} changed files"
            print(f"  📋 {diff_summary_line}", file=sys.stderr)
        else:
            print(f"  ⚠ No files changed since {args.since}", file=sys.stderr)

    try:
        output = mapper.process_directory(
            args.directory,
            extensions=args.extensions,
            respect_gitignore=not args.no_gitignore,
            filter_config=filter_config,
            annotations=not args.no_annotations,
            verbose_header=args.verbose_header,
        )

        # ── Advanced analysis dispatch ──────────────────────────
        analysis_output = ''
        symbol_table = None
        # Finding counts for --fail-on exit-code gating
        finding_counts = {'critical': 0, 'warning': 0}
        # Raw result dicts for --json output, keyed by feature name
        json_results = {}

        if needs_advanced and _ADVANCED_AVAILABLE:
            scan_root = Path(args.directory).resolve()
            all_parsed = getattr(mapper, '_all_parsed', [])
            results = getattr(mapper, '_results', [])
            annotation_map = getattr(mapper, '_annotation_map', {})
            compressed_lines = getattr(mapper, '_compressed_lines', [])

            # Build symbol table if needed by any active feature
            needs_symtable = any([
                args.dead_exports, args.impact, args.trace,
                args.call_graph, args.type_flow, args.verify_flow,
                args.mutations, args.data_flow, args.validate_annotations,
                args.check_boundaries, args.init_boundaries, args.ai_pipeline,
                args.security_audit,
                args.tenant_isolation,
                args.since and not args.no_dependents,
            ])
            if needs_symtable:
                symbol_table = build_symbol_table(all_parsed, scan_root, args.workers)

            # Feature 8: Annotation queries — filters baseplain + appends detail
            if args.query_annotations:
                ann_results = query_annotations(
                    annotation_map, scan_root,
                    tag=args.query_annotations,
                    value_pattern=args.annotation_value,
                )
                # Filter baseplain to only show files matching the annotation query
                matched_abs_files = set(r['abs_file'] for r in ann_results)
                filtered_lines = []
                filtered_results = []
                for i, file_data in enumerate(results):
                    if file_data['file'] in matched_abs_files and i < len(compressed_lines):
                        filtered_lines.append(compressed_lines[i])
                        filtered_results.append(file_data)
                # Recalculate stats from filtered set
                filtered_stats = {'files': len(filtered_lines), 'imports': 0,
                                  'functions': 0, 'schemas': 0, 'types': 0, 'annotated': 0}
                for fd in filtered_results:
                    filtered_stats['imports'] += len(fd.get('imports', []))
                    filtered_stats['functions'] += len(fd.get('functions', []))
                    if fd['file'] in annotation_map:
                        filtered_stats['annotated'] += 1
                    for exp in fd.get('exports', []):
                        if re.search(r'export const \w+Schema\s*=', exp):
                            filtered_stats['schemas'] += 1
                        if re.search(r'export type \w+', exp):
                            filtered_stats['types'] += 1
                header = mapper.create_header(filtered_stats,
                                               annotations=not args.no_annotations,
                                               verbose=args.verbose_header)
                output = header + '\n'.join(filtered_lines)
                # Append the annotation detail section
                json_results['query_annotations'] = ann_results
                analysis_output += format_annotation_query(
                    ann_results, args.query_annotations, args.annotation_value,
                )

            # Feature 5: Dead exports
            if args.dead_exports:
                ignore_pats = args.dead_exports_ignore.split(',') if args.dead_exports_ignore else []
                dead_result = find_dead_exports(symbol_table, scan_root,
                                                ignore_patterns=ignore_pats)
                finding_counts['warning'] += dead_result.get('total_dead', 0)
                json_results['dead_exports'] = dead_result
                analysis_output += format_dead_exports(dead_result)

            # Feature 2: Impact analysis
            if args.impact:
                if not args.impact_from:
                    print("❌ --impact requires --from FILE_PATH", file=sys.stderr)
                    sys.exit(1)
                impact_file = str((scan_root / args.impact_from).resolve())
                impact_result = analyze_impact(
                    args.impact, impact_file, symbol_table, scan_root,
                )
                json_results['impact'] = impact_result
                analysis_output += format_impact(impact_result)

            # Feature 1: Trace mode
            if args.trace:
                trace_file = None
                if args.call_graph_file:
                    trace_file = str((scan_root / args.call_graph_file).resolve())
                trace_result = trace_variable(
                    args.trace, symbol_table, scan_root,
                    source_file=trace_file,
                )
                json_results['trace'] = trace_result
                analysis_output += format_trace(trace_result)

            # Feature 6: Call graph (outbound) or inbound JSX tree
            if args.call_graph:
                if not args.call_graph_file:
                    print("❌ --call-graph requires --file FILE_PATH", file=sys.stderr)
                    sys.exit(1)
                cg_file = str((scan_root / args.call_graph_file).resolve())
                if getattr(args, 'graph_direction', 'both') == 'in':
                    ib_result = build_inbound_jsx_tree(
                        args.call_graph, cg_file, symbol_table, scan_root,
                        depth=args.call_depth,
                    )
                    json_results['call_graph_inbound'] = ib_result
                    analysis_output += format_inbound_jsx_tree(ib_result)
                else:
                    cg_result = build_call_graph(
                        args.call_graph, cg_file, symbol_table, scan_root,
                        depth=args.call_depth,
                    )
                    json_results['call_graph'] = cg_result
                    analysis_output += format_call_graph(cg_result)

            # Feature 4: Structural diff
            if args.diff_structure:
                diff_files = [str((scan_root / f).resolve()) for f in args.diff_structure]
                diff_result = compare_structure(diff_files, scan_root)
                json_results['diff_structure'] = diff_result
                analysis_output += format_diff_structure(diff_result)

            # Feature 9: Type flow
            if args.type_flow:
                tf_result = trace_type_flow(
                    args.type_flow, symbol_table, scan_root,
                )
                json_results['type_flow'] = tf_result
                analysis_output += format_type_flow(tf_result)

            # Feature 12: Verify flow
            if args.verify_flow:
                if not args.from_function:
                    print("❌ --verify-flow requires --from-function", file=sys.stderr)
                    sys.exit(1)
                if not args.call_graph_file:
                    print("❌ --verify-flow requires --file", file=sys.stderr)
                    sys.exit(1)
                try:
                    expected = json.loads(args.verify_flow)
                except json.JSONDecodeError as e:
                    print(f"❌ --verify-flow must be valid JSON array: {e}", file=sys.stderr)
                    sys.exit(1)
                vf_file = str((scan_root / args.call_graph_file).resolve())
                vf_result = verify_flow(
                    entry_function=args.from_function,
                    entry_file=vf_file,
                    expected_steps=expected,
                    symbol_table=symbol_table,
                    scan_root=scan_root,
                    call_depth=args.call_depth,
                )
                json_results['verify_flow'] = vf_result
                analysis_output += format_verify_flow(vf_result)

            # Feature 12b: Verify parallel
            if args.verify_parallel:
                if not args.from_function:
                    print("❌ --verify-parallel requires --from-function", file=sys.stderr)
                    sys.exit(1)
                if not args.call_graph_file:
                    print("❌ --verify-parallel requires --file", file=sys.stderr)
                    sys.exit(1)
                try:
                    vp_names = json.loads(args.verify_parallel)
                except json.JSONDecodeError as e:
                    print(f"❌ --verify-parallel must be valid JSON array: {e}", file=sys.stderr)
                    sys.exit(1)
                vp_file = str((scan_root / args.call_graph_file).resolve())
                vp_result = verify_parallel_calls(
                    function_names=vp_names,
                    entry_function=args.from_function,
                    source_file=vp_file,
                    symbol_table=symbol_table,
                    scan_root=scan_root,
                )
                json_results['verify_parallel'] = vp_result
                analysis_output += format_verify_parallel(vp_result)

            # Feature 13: Mutation tracking
            if args.mutations:
                if not args.call_graph_file:
                    print("❌ --mutations requires --file", file=sys.stderr)
                    sys.exit(1)
                mut_file = str((scan_root / args.call_graph_file).resolve())
                mut_result = analyze_mutations(
                    args.mutations, mut_file, symbol_table, scan_root,
                    max_depth=args.mutations_depth,
                )
                json_results['mutations'] = mut_result
                analysis_output += format_mutations(mut_result)

            # Feature 14: Data flow / taint tracking
            if args.data_flow:
                if not args.from_function:
                    print("❌ --data-flow requires --from-function", file=sys.stderr)
                    sys.exit(1)
                if not args.call_graph_file:
                    print("❌ --data-flow requires --file", file=sys.stderr)
                    sys.exit(1)
                df_file = str((scan_root / args.call_graph_file).resolve())
                df_result = analyze_data_flow(
                    variable_name=args.data_flow,
                    function_name=args.from_function,
                    source_file=df_file,
                    symbol_table=symbol_table,
                    scan_root=scan_root,
                    cross_file=(args.data_flow_depth == 'cross-file'),
                )
                json_results['data_flow'] = df_result
                analysis_output += format_data_flow(df_result)

            # Feature 15: Annotation validation
            if args.validate_annotations:
                checks = None if args.validate_annotations == 'all' else args.validate_annotations
                va_result = validate_annotations(
                    annotation_map, symbol_table, scan_root, checks=checks,
                )
                json_results['validate_annotations'] = va_result
                analysis_output += format_validate_annotations(va_result)

            # Feature 16: Architecture boundary enforcement
            if args.check_boundaries:
                bc_result = check_boundaries(
                    symbol_table, annotation_map, scan_root,
                    rule_filter=args.rule,
                )
                finding_counts['critical'] += len(bc_result.get('violations', []))
                json_results['check_boundaries'] = bc_result
                analysis_output += format_boundaries(bc_result)

            # Feature 16b: Generate starter boundary config
            if args.init_boundaries:
                config_text = init_boundaries(symbol_table, annotation_map, scan_root)
                baseplain_dir = scan_root / '.baseplain'
                baseplain_dir.mkdir(exist_ok=True)
                out_path = baseplain_dir / 'boundaries.yaml'
                with open(out_path, 'w') as f:
                    f.write(config_text)
                print(f"  ✓ Generated {out_path}", file=sys.stderr)
                analysis_output += f"\n  Boundary config written to {out_path}\n"

            # Feature 17: AI Pipeline view
            if args.ai_pipeline:
                pipeline_result = analyze_ai_pipeline(
                    args.ai_pipeline, symbol_table, scan_root, annotation_map,
                )
                json_results['ai_pipeline'] = pipeline_result
                analysis_output += format_ai_pipeline(pipeline_result)

            # Feature 18: Security audit
            if args.security_audit:
                sa_result = security_audit(
                    symbol_table, annotation_map, scan_root,
                    scope=args.security_audit,
                    critical_only=args.critical_only,
                )
                finding_counts['critical'] += len(sa_result.get('critical', []))
                finding_counts['warning'] += len(sa_result.get('warnings', []))
                json_results['security_audit'] = sa_result
                analysis_output += format_security_audit(sa_result)

            # Feature 19: Tenant isolation
            if args.tenant_isolation:
                ti_config_path = Path(args.tenant_config) if args.tenant_config else None
                ti_result = analyze_tenant_isolation(
                    symbol_table, scan_root,
                    config_path=ti_config_path,
                )
                finding_counts['critical'] += len(ti_result.get('critical', []))
                finding_counts['warning'] += len(ti_result.get('warnings', []))
                json_results['tenant_isolation'] = ti_result
                analysis_output += format_tenant_isolation(ti_result)

            # Feature 20: Tenant auth pattern discovery (no symtable needed)
            if args.tenant_discover:
                ti_config_path = Path(args.tenant_config) if args.tenant_config else None
                disc_result = discover_tenant_auth_patterns(scan_root, ti_config_path)
                json_results['tenant_discover'] = disc_result
                analysis_output += format_tenant_discovery(disc_result)

            # Feature 21: Security pattern discovery (no symtable needed)
            if args.security_discover:
                sec_config_path = Path(args.security_config) if args.security_config else \
                    scan_root / '.baseplain' / 'security.yaml'
                disc_result = discover_security_patterns(scan_root, sec_config_path)
                json_results['security_discover'] = disc_result
                analysis_output += format_security_discovery(disc_result)

            # Feature 22: Mutation pattern discovery (no symtable needed)
            if args.mutations_discover:
                stack_config_path = scan_root / '.baseplain' / 'stack.json'
                disc_result = discover_mutation_patterns(scan_root, stack_config_path)
                json_results['mutations_discover'] = disc_result
                analysis_output += format_mutation_discovery(disc_result)

            # Feature 23: Stack discovery (no symtable needed)
            if args.stack_discover:
                sd_result = discover_stack(scan_root, write=args.write)
                json_results['stack_discover'] = sd_result
                analysis_output += format_stack_discovery(sd_result)

            # Feature 11: AI artifacts
            if args.ai_artifacts:
                ai_result = extract_ai_artifacts(all_parsed, scan_root)
                json_results['ai_artifacts'] = ai_result
                analysis_output += format_ai_artifacts(ai_result)

            # Feature 10: Domain grouping (modifies the baseplain output itself)
            if args.group_by:
                groups = group_results(
                    results, annotation_map, compressed_lines,
                    mode=args.group_by, scan_root=scan_root,
                )
                # Replace the compressed lines section in output
                header = mapper.create_header(mapper.stats,
                                               annotations=not args.no_annotations,
                                               verbose=args.verbose_header)
                output = header + format_grouped_output(groups)

        # Append analysis output
        if analysis_output:
            # If a focused analysis feature is active, suppress the full baseplain
            # (baseplain is noise when you're running a specific analysis)
            solo_feature = (args.verify_flow or args.verify_parallel or args.mutations or args.data_flow
                           or args.validate_annotations or args.check_boundaries
                           or args.init_boundaries or args.ai_pipeline
                           or args.impact or args.trace or args.call_graph
                           or args.type_flow or args.dead_exports
                           or args.ai_artifacts or args.diff_structure
                           or args.query_annotations or args.security_audit
                           or args.tenant_isolation or args.tenant_discover
                           or args.security_discover or args.mutations_discover
                           or args.stack_discover)
            if solo_feature and not any([
                args.group_by,  # group-by restructures the baseplain, needs it
            ]):
                output = analysis_output
            else:
                output += '\n' + analysis_output

        # ── JSON mode: structured output replaces formatted text ──────────
        if args.json:
            payload = {
                'schema_version': 1,
                'scan_root': str(Path(args.directory).resolve()),
                'stats': mapper.stats,
                'findings': finding_counts,
                'features': json_results,
            }
            output = json.dumps(payload, indent=2, default=str)

        # ── Truncation-proof output: full report always lands on disk ─────
        report_path = None
        if analysis_output and not args.output:
            try:
                _feat = '-'.join(sorted(json_results.keys())) or 'report'
                _sym = (args.trace or args.impact or args.call_graph
                        or args.mutations or args.data_flow or args.type_flow or '')
                _sym = re.sub(r'[^A-Za-z0-9_.-]', '_', str(_sym))[:40]
                _slug = _feat[:60] + (f"-{_sym}" if _sym else '')
                reports_dir = Path(args.directory).resolve() / '.baseplain' / 'reports'
                reports_dir.mkdir(parents=True, exist_ok=True)
                report_path = reports_dir / f"{_slug}.{'json' if args.json else 'txt'}"
                with open(report_path, 'w', encoding='utf-8') as f:
                    f.write(output)
            except Exception:
                report_path = None

        if args.output:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(output)
            print(f"\n✅ Saved to: {args.output}", file=sys.stderr)
        else:
            # Bounded digest: if anything must be cut, the tool cuts it —
            # explicitly, with a pointer to the full report — never a pipe
            # or a harness truncating blind. JSON is never trimmed.
            budget = 0 if (args.full or args.json) else max(0, args.stdout_budget)
            lines = output.split('\n')
            if budget and len(lines) > budget:
                omitted = len(lines) - budget
                where = (f"full report: {report_path}" if report_path
                         else "re-run with --full or -o FILE")
                print('\n'.join(lines[:budget]))
                print(f"\n… [{omitted} more lines omitted — {where}]")
            else:
                print(output)
            if report_path:
                print(f"\n📄 Full report: {report_path}", file=sys.stderr)

        # Print stats to stderr
        print(f"\n{'='*50}", file=sys.stderr)
        print(f"✅ COMPRESSION COMPLETE", file=sys.stderr)
        print(f"{'='*50}", file=sys.stderr)
        print(f"Files:      {mapper.stats['files']:>10,}", file=sys.stderr)
        print(f"Imports:    {mapper.stats['imports']:>10,}", file=sys.stderr)
        print(f"Functions:  {mapper.stats['functions']:>10,}", file=sys.stderr)
        print(f"Schemas:    {mapper.stats['schemas']:>10,}", file=sys.stderr)
        print(f"Types:      {mapper.stats['types']:>10,}", file=sys.stderr)
        if not args.no_annotations:
            print(f"Annotated:  {mapper.stats['annotated']:>10,}", file=sys.stderr)
        print(f"{'='*50}", file=sys.stderr)

        # ── --fail-on exit-code gate ────────────────────────────
        if args.fail_on != 'never':
            gated = finding_counts['critical']
            if args.fail_on == 'warning':
                gated += finding_counts['warning']
            if gated > 0:
                print(f"\n❌ FAIL: {finding_counts['critical']} critical, "
                      f"{finding_counts['warning']} warning findings "
                      f"(--fail-on {args.fail_on})", file=sys.stderr)
                sys.exit(1)

    except Exception as e:
        print(f"❌ Error: {e}", file=sys.stderr)
        if args.debug:
            import traceback
            traceback.print_exc()
        else:
            print("   (re-run with --debug for a full traceback)", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
