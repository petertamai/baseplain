"""Entry point for pip-installed baseplain.

This thin wrapper imports and calls main() from the original script.
The original 'baseplain' script (no .py extension) still works
directly via shebang for non-pip installations.
"""

import sys
from pathlib import Path


def main():
    # Load the main script by executing it as code (handles shebang)
    script_path = Path(__file__).parent / 'baseplain'
    if not script_path.exists():
        print("Error: baseplain script not found", file=sys.stderr)
        sys.exit(1)

    # Read script, skip shebang, compile and exec to get the main() function
    source = script_path.read_text(encoding='utf-8')
    if source.startswith('#!'):
        source = source[source.index('\n') + 1:]

    # Add the script's directory to path so baseplain_lib imports work
    script_dir = str(script_path.parent)
    if script_dir not in sys.path:
        sys.path.insert(0, script_dir)

    code = compile(source, str(script_path), 'exec')
    namespace = {'__name__': '__main__', '__file__': str(script_path)}
    exec(code, namespace)


if __name__ == "__main__":
    main()
