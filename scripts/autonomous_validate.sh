#!/usr/bin/env bash
set -euo pipefail
# Vollautonomer, KI-freier Doppel-Lauf (~20 Min gesamt bei -d 480 je Lauf)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "${SCRIPT_DIR}/autonomous_validate.py" "$@"
