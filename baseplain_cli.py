"""Console-script entry point for the pip-installed `baseplain` command.

Declared in pyproject.toml as `baseplain = "baseplain_cli:main"`. The actual
logic lives in the packaged module baseplain_lib/_main.py.
"""


def main():
    from baseplain_lib._main import main as _run
    _run()


if __name__ == "__main__":
    main()
