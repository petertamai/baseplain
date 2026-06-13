#!/usr/bin/env bash
# Ensure the `baseplain` CLI is available for the baseplain plugin skill.
# Fast no-op when already installed; best-effort install otherwise; never blocks.

if command -v baseplain >/dev/null 2>&1; then
  exit 0
fi

# Best-effort quiet install with whatever Python tooling is present.
if command -v pip3 >/dev/null 2>&1; then
  pip3 install -q baseplain >/dev/null 2>&1 || true
elif command -v pip >/dev/null 2>&1; then
  pip install -q baseplain >/dev/null 2>&1 || true
elif command -v python3 >/dev/null 2>&1; then
  python3 -m pip install -q baseplain >/dev/null 2>&1 || true
fi

if command -v baseplain >/dev/null 2>&1; then
  echo "baseplain CLI installed and ready."
else
  echo "baseplain plugin: run 'pip install baseplain' to enable its code-intelligence commands."
fi
exit 0
