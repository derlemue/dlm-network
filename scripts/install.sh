#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${HOME}/.local/bin"
mkdir -p "${BIN_DIR}"

cat > "${BIN_DIR}/dlm-network" <<EOF
#!/usr/bin/env bash
PYTHONPATH="${PROJECT_DIR}/src\${PYTHONPATH:+:\$PYTHONPATH}" exec python3 -m dlm_network.main "\$@"
EOF
chmod +x "${BIN_DIR}/dlm-network"

# Rückwärtskompatibler Alias für Muskelgedächtnis / alte Skripte
ln -sf "${BIN_DIR}/dlm-network" "${BIN_DIR}/kbo"

echo "Installiert:"
echo "  - ${BIN_DIR}/dlm-network"
echo "  - ${BIN_DIR}/kbo -> ${BIN_DIR}/dlm-network (Alias)"
echo ""
echo "Hinweis für sudo-Aufrufe (secure_path):"
echo "  sudo ${BIN_DIR}/dlm-network auto"
echo "  # oder einmalig systemweit verlinken:"
echo "  sudo ln -sf ${BIN_DIR}/dlm-network /usr/local/bin/dlm-network"
