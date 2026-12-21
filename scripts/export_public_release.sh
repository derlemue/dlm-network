#!/usr/bin/env bash
set -euo pipefail

# Erzeugt ein 100 % sauberes, GitHub-fähiges Release-Verzeichnis & Tarball per strikter Allowlist.
# Keine data/, reports/, logs/, exports/, PCAPs oder lokale config/target.yaml werden jemals kopiert!

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(python3 -c "import re; from pathlib import Path; print(re.search(r'version\\s*=\\s*\"([^\"]+)\"', Path('${REPO_ROOT}/pyproject.toml').read_text()).group(1))")"
STAGE_DIR="${REPO_ROOT}/dist/dlm-network-v${VERSION}-github"
ARCHIVE_PATH="${REPO_ROOT}/dist/dlm-network-v${VERSION}-github.tar.gz"

rm -rf "${STAGE_DIR}" "${ARCHIVE_PATH}"
mkdir -p "${STAGE_DIR}/config" "${STAGE_DIR}/docs" "${STAGE_DIR}/.github"

# Allowlist-Kopie (nur Code, Tests, Vorlagen & öffentliche Doku)
cp -a "${REPO_ROOT}/src" "${STAGE_DIR}/"
cp -a "${REPO_ROOT}/tests" "${STAGE_DIR}/"
cp -a "${REPO_ROOT}/scripts" "${STAGE_DIR}/"
cp -a "${REPO_ROOT}/config/target.yaml.example" "${STAGE_DIR}/config/"
cp -a "${REPO_ROOT}/config/rules.yaml" "${STAGE_DIR}/config/"
cp -a "${REPO_ROOT}/.github/." "${STAGE_DIR}/.github/"

for f in README.md MANUAL.md CHANGELOG.md CONTRIBUTING.md SECURITY.md LICENSE pyproject.toml Makefile .gitignore .dockerignore .env.example docker-compose.yml docker-compose.override.example.yml; do
  if [ -f "${REPO_ROOT}/${f}" ]; then
    cp -a "${REPO_ROOT}/${f}" "${STAGE_DIR}/"
  fi
done
if [ -d "${REPO_ROOT}/deploy" ]; then
  cp -a "${REPO_ROOT}/deploy" "${STAGE_DIR}/"
fi

if [ -f "${REPO_ROOT}/docs/hardware_and_analysis_suite.md" ]; then
  cp -a "${REPO_ROOT}/docs/hardware_and_analysis_suite.md" "${STAGE_DIR}/docs/"
fi
if [ -f "${REPO_ROOT}/docs/suite_architecture.md" ]; then
  cp -a "${REPO_ROOT}/docs/suite_architecture.md" "${STAGE_DIR}/docs/"
fi
if [ -d "${REPO_ROOT}/docs/assets" ]; then
  cp -a "${REPO_ROOT}/docs/assets" "${STAGE_DIR}/docs/"
fi
if [ -d "${REPO_ROOT}/docs/man" ]; then
  cp -a "${REPO_ROOT}/docs/man" "${STAGE_DIR}/docs/"
fi

# Cache-Artefakte sicher entfernen
find "${STAGE_DIR}" -type d \( -name "__pycache__" -o -name ".pytest_cache" -o -name "*.egg-info" \) -exec rm -rf {} + 2>/dev/null || true

# In Staging-Kopie lokale /home/<user>-Pfade gegen neutralen Platzhalter ersetzen (nur in Doku/Text)
python3 - <<PY
import re
from pathlib import Path
stage = Path("${STAGE_DIR}")
rx = re.compile(r"/home/[a-zA-Z0-9._\\-]+")
for fp in stage.rglob("*"):
    if not fp.is_file() or fp.suffix.lower() not in (".md", ".py", ".sh", ".toml", ".yml", ".yaml", ".example"):
        continue
    if fp.name == "check_release_hygiene.py":
        continue
    txt = fp.read_text(encoding="utf-8", errors="ignore")
    new = rx.sub("/home/user", txt)
    if new != txt:
        fp.write_text(new, encoding="utf-8")
PY

# Verbindlicher Hygiene-Check auf dem fertigen Staging-Tree!
python3 "${REPO_ROOT}/scripts/check_release_hygiene.py" --root "${STAGE_DIR}" --local-config "${REPO_ROOT}/config/target.yaml"

tar -C "${REPO_ROOT}/dist" -czf "${ARCHIVE_PATH}" "dlm-network-v${VERSION}-github"
echo "EXPORT OK: ${STAGE_DIR}"
echo "ARCHIVE  : ${ARCHIVE_PATH}"
