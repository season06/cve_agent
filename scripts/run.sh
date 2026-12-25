#!/bin/bash
# launchd entry point: load .env, then become the Python program named in the arguments.
set -euo pipefail
cd "$(dirname "$0")/.."
set -a
. ./.env
set +a
exec .venv/bin/python -u "$@"
