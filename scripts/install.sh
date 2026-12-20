#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${HOME}/.local/bin"
MAN_DIR="${HOME}/.local/share/man/man1"
mkdir -p "${BIN_DIR}" "${MAN_DIR}"

cat > "${BIN_DIR}/dlm-network" <<EOF
#!/usr/bin/env bash
PYTHONPATH="${PROJECT_DIR}/src\${PYTHONPATH:+:\$PYTHONPATH}" exec python3 -m dlm_network.main "\$@"
EOF
chmod +x "${BIN_DIR}/dlm-network"

if [ -f "${PROJECT_DIR}/docs/man/dlm-network.1" ]; then
  cp "${PROJECT_DIR}/docs/man/dlm-network.1" "${MAN_DIR}/dlm-network.1"
fi

echo "Installiert:"
echo "  - ${BIN_DIR}/dlm-network"
echo "  - ${MAN_DIR}/dlm-network.1"
echo ""
echo "Manpage anzeigen:"
echo "  man -l ${MAN_DIR}/dlm-network.1"
echo ""
echo "Hinweis für sudo-Aufrufe (secure_path):"
echo "  sudo ${BIN_DIR}/dlm-network auto"
echo "  # oder einmalig systemweit verlinken:"
echo "  sudo ln -sf ${BIN_DIR}/dlm-network /usr/local/bin/dlm-network"