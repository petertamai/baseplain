"""
AI Pipeline View for baseplain.

Maps the full pipeline: prompt config → tool declarations → executor registry
→ handler functions → side effects. Shows the complete flow from promptId
to what the AI can actually DO in one view.
"""

from pathlib import Path
from typing import List, Dict, Optional, Set, Tuple
import re
import sys

from .symbol_table import SymbolTable, reparse_file
from .call_graph import (
    _find_function_node, _resolve_registry_values,
    _resolve_registry_key_value_map, _resolve_call, _get_text,
)
from .mutations import analyze_mutations


def analyze_ai_pipeline(
    prompt_id: str,
    symbol_table: SymbolTable,
    scan_root: Path,
    annotation_map: Dict[str, Dict[str, str]],
) -> Dict:
    """Analyze the full AI pipeline for a given promptId.

    Returns the complete mapping: prompt config → tools → executors → side effects.
    """
    # Step 1: Find and parse the prompt registry
    registry_info = _find_prompt_registry(scan_root)
    if not registry_info:
        return {'error': 'Could not find prompt registry (prompts/registry.ts)'}

    registry_file, prompts = registry_info

    # Handle "all" — return overview
    if prompt_id == 'all':
        return _build_overview(prompts, registry_file, scan_root)

    # Find the specific prompt
    prompt = prompts.get(prompt_id)
    if not prompt:
        available = ', '.join(sorted(prompts.keys()))
        return {'error': f'Prompt "{prompt_id}" not found. Available: {available}'}

    # Step 2: Resolve tool declarations
    tools = []
    tools_file = None
    if prompt.get('tools_import'):
        tools_file, tools = _resolve_tools(
            prompt['tools_import'], registry_file, scan_root,
        )

    # Step 3: Find the executor registry for this pipeline
    executor_registry = _find_executor_registry(
        prompt_id, tools, symbol_table, scan_root,
    )

    # Step 4: Match tools to executors and get side effects
    mappings = []
    unmapped_tools = []
    unregistered_executors = []

    executor_map = executor_registry.get('key_value_map', {}) if executor_registry else {}
    executor_file = executor_registry.get('file', '') if executor_registry else ''

    tool_names = set(t['name'] for t in tools)

    for tool in tools:
        name = tool['name']
        handler_name = executor_map.get(name)

        if handler_name:
            # Resolve the handler to its actual function
            side_effect = _get_handler_side_effect(
                handler_name, executor_file, symbol_table, scan_root,
            )
            mappings.append({
                'tool': name,
                'handler': handler_name,
                'handler_file': side_effect.get('file', ''),
                'category': side_effect.get('category', 'UNKNOWN'),
            })
        else:
            unmapped_tools.append(name)
            mappings.append({
                'tool': name,
                'handler': None,
                'handler_file': '',
                'category': 'UNMAPPED',
            })

    # Check for unregistered executors
    for key in executor_map:
        if key not in tool_names:
            unregistered_executors.append(key)

    # Step 5: Find client entry points
    entry_points = _find_client_entry_points(prompt_id, scan_root)

    rel_registry = str(Path(registry_file).relative_to(scan_root))
    rel_tools = str(Path(tools_file).relative_to(scan_root)) if tools_file else None

    return {
        'prompt_id': prompt_id,
        'config': {
            'registry': rel_registry,
            'model': prompt.get('model', ''),
            'prompt_file': prompt.get('promptFile', ''),
            'required_variables': prompt.get('requiredVariables', []),
            'optional_variables': prompt.get('optionalVariables', []),
        },
        'tools_file': rel_tools,
        'tools_count': len(tools),
        'mappings': mappings,
        'unmapped_tools': unmapped_tools,
        'unregistered_executors': unregistered_executors,
        'entry_points': entry_points,
    }


# ─── Step 1: Parse prompt registry ──────────────────────────────────────────

def _find_prompt_registry(scan_root: Path) -> Optional[Tuple[str, Dict]]:
    """Find and parse the prompt registry file."""
    candidates = [
        scan_root / 'integrations/google-gemini/prompts/registry.ts',
        scan_root / 'lib/ai/prompts/registry.ts',
    ]

    for path in candidates:
        if path.exists():
            prompts = _parse_registry(str(path))
            if prompts:
                return str(path), prompts

    # Fallback: search for files exporting GEMINI_PROMPTS or similar
    for ts_file in scan_root.rglob('*/prompts/registry.ts'):
        prompts = _parse_registry(str(ts_file))
        if prompts:
            return str(ts_file), prompts

    return None


def _parse_registry(file_path: str) -> Dict:
    """Parse prompt config entries from a registry file."""
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
    except Exception:
        return {}

    prompts = {}

    # Match prompt entries: 'prompt-id': { ... }
    entry_pattern = re.compile(
        r"'([a-z][\w-]+)':\s*\{([^}]*(?:\{[^}]*\}[^}]*)*)\}",
        re.DOTALL,
    )

    for m in entry_pattern.finditer(content):
        prompt_id = m.group(1)
        body = m.group(2)

        prompt = {'id': prompt_id}

        # Extract fields
        model_m = re.search(r"model:\s*'([^']+)'", body)
        if model_m:
            prompt['model'] = model_m.group(1)

        file_m = re.search(r"promptFile:\s*'([^']+)'", body)
        if file_m:
            prompt['promptFile'] = file_m.group(1)

        req_m = re.search(r"requiredVariables:\s*\[([^\]]+)\]", body)
        if req_m:
            prompt['requiredVariables'] = [
                v.strip().strip("'\"") for v in req_m.group(1).split(',')
                if v.strip().strip("'\"")
            ]

        opt_m = re.search(r"optionalVariables:\s*\[([^\]]*)\]", body)
        if opt_m:
            prompt['optionalVariables'] = [
                v.strip().strip("'\"") for v in opt_m.group(1).split(',')
                if v.strip().strip("'\"")
            ]

        tools_m = re.search(r"tools:\s*(\w+)", body)
        if tools_m:
            prompt['tools_import'] = tools_m.group(1)

        prompts[prompt_id] = prompt

    return prompts


# ─── Step 2: Resolve tool declarations ───────────────────────────────────────

def _resolve_tools(tools_var: str, registry_file: str,
                    scan_root: Path) -> Tuple[Optional[str], List[Dict]]:
    """Find the tools array and extract tool names."""
    # Find where tools_var is imported from
    try:
        with open(registry_file, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
    except Exception:
        return None, []

    # Find import: import { BUILDER_TOOLS } from '../tools/builder'
    import_m = re.search(
        rf"import\s*\{{\s*{re.escape(tools_var)}\s*\}}\s*from\s*['\"]([^'\"]+)['\"]",
        content,
    )
    if not import_m:
        return None, []

    import_path = import_m.group(1)

    # Resolve the import path
    from .graph_resolver import resolve_import
    resolved = resolve_import(import_path, registry_file, str(scan_root))
    if not resolved:
        return None, []

    tools_file = str(resolved)

    # Extract tool names from the file AND its imports
    try:
        with open(tools_file, 'r', encoding='utf-8', errors='ignore') as f:
            tools_content = f.read()
    except Exception:
        return tools_file, []

    tools = []
    seen_names = set()

    # Direct name: declarations in this file
    for m in re.finditer(r"name:\s*'([^']+)'", tools_content):
        name = m.group(1)
        if name not in seen_names:
            tools.append({'name': name})
            seen_names.add(name)

    # Also check imported tool files for name: declarations
    tools_dir = Path(tools_file).parent
    for m in re.finditer(r"from\s*['\"](\.[^'\"]+)['\"]", tools_content):
        import_path = m.group(1)
        imported_file = (tools_dir / import_path).resolve()
        # Try extensions
        for ext in ('', '.ts', '.tsx', '/index.ts'):
            candidate = Path(str(imported_file) + ext)
            if candidate.is_file():
                try:
                    with open(candidate, 'r', encoding='utf-8', errors='ignore') as f:
                        imported_content = f.read()
                    for nm in re.finditer(r"name:\s*'([^']+)'", imported_content):
                        name = nm.group(1)
                        if name not in seen_names:
                            tools.append({'name': name})
                            seen_names.add(name)
                except Exception:
                    pass
                break

    return tools_file, tools


# ─── Step 3: Find executor registry ─────────────────────────────────────────

def _find_executor_registry(prompt_id: str, tools: List[Dict],
                             symbol_table: SymbolTable,
                             scan_root: Path) -> Optional[Dict]:
    """Find the executor registry that handles this pipeline's tools."""
    if not tools:
        return None

    # Strategy: search for files containing a Record<...> with the first few tool names
    sample_tools = [t['name'] for t in tools[:3]]
    all_files = set(symbol_table.exports.keys()) | set(symbol_table.imports.keys())

    for fp in all_files:
        try:
            with open(fp, 'r', encoding='utf-8', errors='ignore') as f:
                # Read first 5000 chars
                head = f.read(5000)
            if all(tool in head for tool in sample_tools) and 'handlers' in head.lower():
                # Parse the registry
                root_node, source_bytes = reparse_file(fp)
                # Look for a const with handler-like name
                for var_name in ('handlers', 'commandHandlers', 'executors'):
                    kv_map = _resolve_registry_key_value_map(root_node, source_bytes, var_name)
                    if kv_map and any(t['name'] in kv_map for t in tools):
                        rel = str(Path(fp).relative_to(scan_root))
                        return {
                            'file': fp,
                            'rel_file': rel,
                            'key_value_map': kv_map,
                        }
        except Exception:
            continue

    return None


# ─── Step 4: Handler side effects ────────────────────────────────────────────

def _get_handler_side_effect(handler_name: str, registry_file: str,
                               symbol_table: SymbolTable,
                               scan_root: Path) -> Dict:
    """Resolve a handler reference and get its primary side effect category."""
    # handler_name is like "fieldMutationHandlers.add_fields" or "passthroughHandlers.respond_to_user"
    resolved = _resolve_call(handler_name, registry_file, symbol_table)
    if not resolved and '.' in handler_name:
        resolved = _resolve_call(handler_name.split('.')[-1], registry_file, symbol_table)

    if not resolved:
        return {'file': '', 'category': 'UNKNOWN'}

    resolved_file, func_name = resolved
    rel = str(Path(resolved_file).relative_to(scan_root))

    # Quick mutation check — look for fetch POST, prisma writes, state mutations
    try:
        with open(resolved_file, 'r', encoding='utf-8', errors='ignore') as f:
            func_source = f.read()

        # Find the function body (rough text search)
        # Look from function declaration to next export/function
        func_start = func_source.find(f'function {func_name}')
        if func_start == -1:
            func_start = func_source.find(f'{func_name} =')
        if func_start == -1:
            func_start = 0

        body = func_source[func_start:func_start + 3000]

        if 'prisma.' in body and any(w in body for w in ('create(', 'update(', 'delete(', 'upsert(')):
            category = 'DB WRITE'
        elif "method: 'POST'" in body or 'method: "POST"' in body:
            category = 'DB WRITE'
        elif "method: 'PUT'" in body or "method: 'DELETE'" in body:
            category = 'API CALL'
        elif 'ctx.addField' in body or 'ctx.removeField' in body or 'ctx.updateField' in body:
            category = 'STATE'
        elif 'ctx.setLoadingStatus' in body and ('fetch(' in body):
            category = 'API CALL'
        elif 'return {' in body and 'success:' in body and 'fetch(' not in body:
            category = 'PASSTHROUGH'
        else:
            category = 'LOGIC'

    except Exception:
        category = 'UNKNOWN'

    return {
        'file': f"{rel}:{func_name}",
        'category': category,
    }


# ─── Step 5: Client entry points ────────────────────────────────────────────

def _find_client_entry_points(prompt_id: str, scan_root: Path) -> List[Dict]:
    """Find files that call the chat API with this promptId."""
    entries = []

    for tsx_file in scan_root.rglob('*.tsx'):
        if 'node_modules' in str(tsx_file) or '.next' in str(tsx_file):
            continue
        try:
            with open(tsx_file, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read(50000)
            if prompt_id in content and 'promptId' in content:
                rel = str(tsx_file.relative_to(scan_root))
                # Find the line
                for i, line in enumerate(content.split('\n')):
                    if prompt_id in line and 'promptId' in line:
                        entries.append({'file': rel, 'line': i + 1})
                        break
                else:
                    entries.append({'file': rel, 'line': 0})
        except Exception:
            continue

    return entries


# ─── Overview mode ───────────────────────────────────────────────────────────

def _build_overview(prompts: Dict, registry_file: str, scan_root: Path) -> Dict:
    """Build a summary of all registered prompts."""
    overview = []
    for pid, config in sorted(prompts.items()):
        tools_count = 0
        if config.get('tools_import'):
            _, tools = _resolve_tools(config['tools_import'], registry_file, scan_root)
            tools_count = len(tools)

        overview.append({
            'id': pid,
            'model': config.get('model', ''),
            'tools': tools_count,
            'has_tools': bool(config.get('tools_import')),
        })

    return {
        'prompt_id': 'all',
        'overview': overview,
    }


# ─── Formatting ──────────────────────────────────────────────────────────────

def format_ai_pipeline(result: Dict) -> str:
    """Format AI pipeline analysis results."""
    if result.get('error'):
        return f"\n  ⚠ {result['error']}\n"

    # Overview mode
    if result['prompt_id'] == 'all':
        return _format_overview(result)

    lines = [
        f"\n{'═' * 60}",
        f"  AI PIPELINE: {result['prompt_id']}",
        f"{'═' * 60}",
    ]

    # Config
    cfg = result['config']
    lines.append(f"\n  PROMPT CONFIG:")
    lines.append(f"    Registry:     {cfg['registry']}")
    lines.append(f"    Model:        {cfg['model']}")
    if cfg.get('prompt_file'):
        lines.append(f"    Prompt file:  {cfg['prompt_file']}.md")
    if cfg.get('required_variables'):
        lines.append(f"    Variables:    {', '.join(cfg['required_variables'])}")
    if cfg.get('optional_variables'):
        lines.append(f"    Optional:     {', '.join(cfg['optional_variables'])}")

    # Tools → Executors
    mappings = result.get('mappings', [])
    if mappings:
        lines.append(f"\n  TOOLS → EXECUTORS ({len(mappings)} tools):")
        for m in mappings:
            if m['handler']:
                handler_short = m['handler_file'] or m['handler']
                cat = m['category']
                lines.append(f"    ✓ {m['tool']:<25} → {handler_short:<35} [{cat}]")
            else:
                lines.append(f"    ✗ {m['tool']:<25} → UNMAPPED")
    elif result.get('tools_count', 0) == 0:
        lines.append(f"\n  TOOLS: None (JSON response mode, no function calling)")

    # Unmapped / unregistered
    if result.get('unmapped_tools'):
        lines.append(f"\n  ⚠ UNMAPPED TOOLS ({len(result['unmapped_tools'])}):")
        for t in result['unmapped_tools']:
            lines.append(f"    ✗ {t} — declared in tools but no executor handler")

    if result.get('unregistered_executors'):
        lines.append(f"\n  ⚠ UNREGISTERED EXECUTORS ({len(result['unregistered_executors'])}):")
        for e in result['unregistered_executors']:
            lines.append(f"    ✗ {e} — in executor registry but no tool declaration")

    # Entry points
    entries = result.get('entry_points', [])
    if entries:
        lines.append(f"\n  CLIENT ENTRY POINTS:")
        for ep in entries:
            lines.append(f"    {ep['file']}:{ep['line']}")

    lines.append(f"\n{'═' * 60}")
    return '\n'.join(lines) + '\n'


def _format_overview(result: Dict) -> str:
    """Format the all-pipelines overview."""
    lines = [
        f"\n{'═' * 60}",
        f"  AI PIPELINES OVERVIEW",
        f"{'═' * 60}",
        "",
    ]

    for p in result['overview']:
        if p['has_tools']:
            lines.append(f"    {p['id']:<28} {p['tools']:>2} tools   model: {p['model']}")
        else:
            lines.append(f"    {p['id']:<28}  0 tools   model: {p['model']}  (JSON mode)")

    lines.append(f"\n{'═' * 60}")
    return '\n'.join(lines) + '\n'
