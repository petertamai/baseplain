"""
AI artifact extraction for baseplain.

Extracts AI-related artifacts from the codebase: prompt/system-message files,
tool declarations, and detects tool overlap between different tool sets.
"""

from pathlib import Path
from typing import List, Dict, Set
import re
import sys


# Patterns that indicate prompt/instruction files
PROMPT_FILE_PATTERNS = [
    r'.*prompt.*\.(ts|tsx|js|md|txt)$',
    r'.*system-message.*',
    r'.*assistant.*\.md$',
    r'.*instructions.*\.md$',
]

# Patterns in code that indicate tool declarations
TOOL_DECLARATION_PATTERNS = [
    # Gemini/OpenAI style: { name: "...", description: "...", parameters: ... }
    r'name:\s*["\']([^"\']+)["\'].*?description:\s*["\']([^"\']+)["\']',
    # Array of tools
    r'tools?\s*[:=]\s*\[',
]


def extract_ai_artifacts(
    all_parsed: List[Dict],
    scan_root: Path,
) -> Dict:
    """Extract AI-related artifacts from parsed files.

    Args:
        all_parsed: list of parse result dicts
        scan_root: for relative path display

    Returns:
        {
            'prompt_files': [{'file': str, 'lines': int, 'variables': int}],
            'tool_files': [{'file': str, 'tools': [{'name': str, 'description': str}]}],
            'tool_overlap': [{'tool': str, 'files': [str]}],
        }
    """
    prompt_files = []
    tool_files = []
    all_tools = {}  # tool_name -> [files]

    compiled_prompt_patterns = [re.compile(p, re.IGNORECASE) for p in PROMPT_FILE_PATTERNS]

    for parsed in all_parsed:
        file_path = parsed['file']
        rel_path = str(Path(file_path).relative_to(scan_root))

        # Check if it's a prompt file
        is_prompt = any(p.search(rel_path) for p in compiled_prompt_patterns)

        if is_prompt:
            info = _analyze_prompt_file(file_path)
            if info:
                info['file'] = rel_path
                prompt_files.append(info)

        # Check for tool declarations in TypeScript/JS files
        if Path(file_path).suffix in ('.ts', '.tsx', '.js', '.jsx'):
            tools = _extract_tool_declarations(file_path)
            if tools:
                tool_files.append({
                    'file': rel_path,
                    'tools': tools,
                })
                for tool in tools:
                    all_tools.setdefault(tool['name'], []).append(rel_path)

    # Find overlaps
    tool_overlap = [
        {'tool': name, 'files': files}
        for name, files in sorted(all_tools.items())
        if len(files) > 1
    ]

    return {
        'prompt_files': sorted(prompt_files, key=lambda p: p['file']),
        'tool_files': sorted(tool_files, key=lambda t: t['file']),
        'tool_overlap': tool_overlap,
    }


def _analyze_prompt_file(file_path: str) -> Dict:
    """Analyze a prompt file for line count and variable references."""
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
            lines = content.count('\n') + 1

        # Count template variables: ${...} or {variableName}
        variables = set(re.findall(r'\$\{(\w+)\}|\{(\w+)\}', content))
        var_count = len(variables)

        return {'lines': lines, 'variables': var_count}
    except Exception:
        return None


def _extract_tool_declarations(file_path: str) -> List[Dict]:
    """Extract tool declarations from a TypeScript/JS file.

    Requires tool-specific structure (Bug #6 fix): a name: field PLUS at least
    one of: parameters/inputSchema/input_schema, or type: "function"/"tool".
    Filters out data tables (country lists, BigQuery columns, config objects).
    """
    # Skip files that are clearly data tables, not tool declarations
    lower_path = file_path.lower()
    if any(skip in lower_path for skip in (
        'country', 'locale', 'timezone', 'currency', 'language',
        'bigquery', 'migration', 'seed', 'fixture',
    )):
        return []

    tools = []
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()

        lines = content.split('\n')
        name_pattern = re.compile(
            r'(?:name|functionName)\s*:\s*["\']([a-zA-Z_]\w*)["\']',
        )

        for i, line in enumerate(lines):
            name_m = name_pattern.search(line)
            if not name_m:
                continue

            # Check surrounding 10 lines for tool-specific markers
            window_start = max(0, i - 5)
            window_end = min(len(lines), i + 10)
            window = '\n'.join(lines[window_start:window_end])

            has_params = bool(re.search(
                r'(?:parameters|inputSchema|input_schema|properties)\s*:', window
            ))
            has_type_func = bool(re.search(
                r'type\s*:\s*["\'](?:function|tool)', window
            ))
            has_desc = bool(re.search(r'description\s*:', window))

            # Must have parameters/inputSchema OR type:"function" to be a real tool
            if not (has_params or has_type_func):
                continue

            name = name_m.group(1)
            desc = ''
            if has_desc:
                desc_m = re.search(r'description\s*:\s*["\'](.+?)["\']', window)
                if desc_m:
                    desc = desc_m.group(1)[:80]

            tools.append({'name': name, 'description': desc})

    except Exception:
        pass

    return tools


def format_ai_artifacts(result: Dict) -> str:
    """Format AI artifact results."""
    lines = [
        f"\n{'═' * 60}",
        f"  AI ARTIFACTS",
        f"{'═' * 60}",
    ]

    # Prompt files
    prompts = result['prompt_files']
    lines.append(f"\n  Prompt Files ({len(prompts)}):")
    if prompts:
        for p in prompts:
            lines.append(f"    {p['file']}  ({p['lines']} lines, {p['variables']} variables)")
    else:
        lines.append("    (none found)")

    # Tool declarations
    tool_files = result['tool_files']
    total_tools = sum(len(t['tools']) for t in tool_files)
    lines.append(f"\n  Tool Declarations ({total_tools} tools in {len(tool_files)} files):")
    if tool_files:
        for tf in tool_files:
            lines.append(f"    {tf['file']}:")
            for tool in tf['tools']:
                desc = f" — {tool['description']}" if tool['description'] else ''
                lines.append(f"      {tool['name']}{desc}")
    else:
        lines.append("    (none found)")

    # Overlaps
    overlaps = result['tool_overlap']
    if overlaps:
        lines.append(f"\n  Tool Overlap ({len(overlaps)} shared names):")
        for ov in overlaps:
            lines.append(f"    ⚠ {ov['tool']} defined in:")
            for f in ov['files']:
                lines.append(f"      - {f}")

    lines.append(f"\n{'═' * 60}")
    return '\n'.join(lines) + '\n'
