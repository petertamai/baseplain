"""Shared test harness: runs the baseplain CLI against the fixture miniapp."""
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI = REPO_ROOT / "baseplain"
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "miniapp"


def run_baseplain(*args: str, cwd: Path = FIXTURE):
    """Run the CLI with the given args from the fixture root.

    Returns (exit_code, stdout, stderr).
    """
    cmd = [sys.executable, str(CLI), ".", "-e", ".ts", ".tsx", ".js", *args]
    proc = subprocess.run(
        cmd, cwd=cwd, capture_output=True, text=True, timeout=120
    )
    return proc.returncode, proc.stdout, proc.stderr


@pytest.fixture(scope="session")
def baseplain():
    return run_baseplain


@pytest.fixture(scope="session")
def fixture_root():
    return FIXTURE
