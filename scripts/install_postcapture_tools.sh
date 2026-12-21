#!/usr/bin/env bash
set -euo pipefail

# Installer & Status-Check für alle 9 optionalen Post-Capture-Suite-Werkzeuge
# von dlm-network (Wireshark, TShark, tcpdump, Suricata, Zeek, Zui, NetworkMiner, jq, CyberChef).
#
# Aufruf:
#   ./scripts/install_postcapture_tools.sh --check          # Nur Status anzeigen (kein sudo nötig)
#   sudo ./scripts/install_postcapture_tools.sh --cli-only  # CLI-Engines: tshark, tcpdump, suricata, jq, zeek
#   sudo ./scripts/install_postcapture_tools.sh --all       # Alle 9 Werkzeuge (inkl. Desktop/GUI + CyberChef)
#   sudo ./scripts/install_postcapture_tools.sh --tool zeek # Einzelnes Werkzeug installieren
#   ./scripts/install_postcapture_tools.sh --all --dry-run  # Befehle nur anzeigen

MODE="check"
SINGLE_TOOL=""
DRY_RUN=0

while [ $# -gt 0 ]; do
  case "$1" in
    --check) MODE="check" ;;
    --cli-only) MODE="cli" ;;
    --all) MODE="all" ;;
    --tool)
      shift
      SINGLE_TOOL="${1:-}"
      MODE="single"
      if [ -z "${SINGLE_TOOL}" ]; then
        echo "Fehler: --tool benötigt einen Werkzeugnamen." >&2
        exit 2
      fi
      ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help)
      sed -n '3,12p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Unbekannte Option: $1 (siehe --help)" >&2
      exit 2
      ;;
  esac
  shift
done

run_cmd() {
  if [ "${DRY_RUN}" -eq 1 ]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

find_tool() {
  local name="$1"
  command -v "${name}" 2>/dev/null && return 0
  for cand in "/usr/local/bin/${name}" "/usr/bin/${name}" "/opt/zeek/bin/${name}"; do
    if [ -x "${cand}" ]; then
      echo "${cand}"
      return 0
    fi
  done
  return 1
}

require_root() {
  if [ "${DRY_RUN}" -eq 0 ] && [ "${EUID}" -ne 0 ]; then
    echo "Bitte mit sudo ausführen: sudo $0 $*" >&2
    exit 1
  fi
}

print_status() {
  local ok=0 total=0
  printf "\n%-14s %-5s %-10s %s\n" "Werkzeug" "Typ" "Status" "Pfad / Hinweis"
  printf "%-14s %-5s %-10s %s\n" "--------------" "-----" "----------" "----------------------------------------"
  local spec name kind hint path
  for spec in \
    "tshark:CLI:sudo apt-get install -y tshark" \
    "tcpdump:CLI:sudo apt-get install -y tcpdump" \
    "suricata:CLI:sudo apt-get install -y suricata" \
    "jq:CLI:sudo apt-get install -y jq" \
    "zeek:CLI:https://zeek.org/get-zeek/" \
    "wireshark:GUI:sudo apt-get install -y wireshark" \
    "zui:GUI:https://www.brimdata.io/download/" \
    "networkminer:GUI:https://www.netresec.com/?page=NetworkMiner" \
    "cyberchef:GUI:https://gchq.github.io/CyberChef/"; do
    IFS=':' read -r name kind hint <<< "${spec}"
    total=$((total + 1))
    if path="$(find_tool "${name}")"; then
      ok=$((ok + 1))
      printf "%-14s %-5s %-10s %s\n" "${name}" "${kind}" "OK" "${path}"
    else
      printf "%-14s %-5s %-10s %s\n" "${name}" "${kind}" "FEHLT" "${hint}"
    fi
  done
  printf "\nGesamt: %d/%d installiert.\n" "${ok}" "${total}"
}

install_apt_pkg() {
  local pkg="$1"
  if find_tool "${pkg}" >/dev/null; then
    echo "[OK] ${pkg} ist bereits installiert."
    return 0
  fi
  echo "[INSTALL] APT-Paket: ${pkg}"
  if [ "${DRY_RUN}" -eq 1 ]; then
    echo "[dry-run] DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ${pkg}"
  else
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${pkg}"
  fi
}

apt_update_once() {
  if [ "${APT_UPDATED:-0}" -eq 0 ]; then
    run_cmd apt-get update
    APT_UPDATED=1
  fi
}

install_zeek() {
  if find_tool zeek >/dev/null; then
    echo "[OK] zeek ist bereits installiert ($(find_tool zeek))."
    return 0
  fi
  echo "[INSTALL] Zeek über APT oder offizielles OBS-Repository …"
  apt_update_once
  if apt-cache show zeek >/dev/null 2>&1; then
    install_apt_pkg zeek
    return 0
  fi
  # Offizielles Debian/Ubuntu-OBS-Repo (Fallback-Hinweis bei unbekannter Distro)
  local distro_id="Debian_12"
  if [ -f /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    case "${ID:-}:${VERSION_ID:-}" in
      debian:12*) distro_id="Debian_12" ;;
      debian:13*) distro_id="Debian_13" ;;
      ubuntu:24.04*) distro_id="xUbuntu_24.04" ;;
      ubuntu:22.04*) distro_id="xUbuntu_22.04" ;;
      kali:*) distro_id="Debian_12" ;;
    esac
  fi
  local repo_base="https://download.opensuse.org/repositories/security:/zeek/${distro_id}"
  if [ "${DRY_RUN}" -eq 1 ]; then
    echo "[dry-run] echo 'deb ${repo_base}/ /' > /etc/apt/sources.list.d/security:zeek.list"
    echo "[dry-run] curl -fsSL ${repo_base}/Release.key | gpg --dearmor > /etc/apt/trusted.gpg.d/security_zeek.gpg"
    echo "[dry-run] apt-get update && apt-get install -y zeek-lts"
    return 0
  fi
  if command -v curl >/dev/null 2>&1 && command -v gpg >/dev/null 2>&1; then
    curl -fsSL "${repo_base}/Release.key" | gpg --dearmor > /etc/apt/trusted.gpg.d/security_zeek.gpg
    echo "deb ${repo_base}/ /" > /etc/apt/sources.list.d/security:zeek.list
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends zeek-lts || \
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends zeek
    if [ -x /opt/zeek/bin/zeek ] && [ ! -e /usr/local/bin/zeek ]; then
      ln -sf /opt/zeek/bin/zeek /usr/local/bin/zeek
    fi
  else
    echo "[HINWEIS] curl/gpg fehlt – Zeek manuell installieren: https://zeek.org/get-zeek/" >&2
  fi
}

install_cyberchef() {
  if find_tool cyberchef >/dev/null; then
    echo "[OK] cyberchef ist bereits installiert ($(find_tool cyberchef))."
    return 0
  fi
  echo "[INSTALL] CyberChef (offline HTML-Bundle unter /opt/cyberchef) …"
  if [ "${DRY_RUN}" -eq 1 ]; then
    echo "[dry-run] Download neuestes CyberChef_v*.zip von GitHub Releases -> /opt/cyberchef + /usr/local/bin/cyberchef"
    return 0
  fi
  apt_update_once
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends curl jq unzip
  local dl_url tmp_zip html_file
  dl_url="$(curl -fsSL https://api.github.com/repos/gchq/CyberChef/releases/latest | jq -r '.assets[] | select(.name | test("^CyberChef.*\\.zip$"; "i")) | .browser_download_url' | head -n 1)"
  if [ -z "${dl_url}" ]; then
    echo "[HINWEIS] CyberChef-Release-URL konnte nicht ermittelt werden: https://gchq.github.io/CyberChef/" >&2
    return 1
  fi
  tmp_zip="$(mktemp /tmp/cyberchef-XXXXXX.zip)"
  trap 'rm -f "${tmp_zip}"' RETURN
  curl -fsSL "${dl_url}" -o "${tmp_zip}"
  mkdir -p /opt/cyberchef
  unzip -qo "${tmp_zip}" -d /opt/cyberchef
  html_file="$(find /opt/cyberchef -maxdepth 1 -name 'CyberChef_v*.html' | sort -V | tail -n 1)"
  if [ -n "${html_file}" ]; then
    ln -sf "${html_file}" /opt/cyberchef/index.html
  fi
  cat > /usr/local/bin/cyberchef <<'EOF'
#!/usr/bin/env bash
xdg-open "file:///opt/cyberchef/index.html${1:+?}$1" >/dev/null 2>&1 &
EOF
  chmod 0755 /usr/local/bin/cyberchef
  echo "[OK] CyberChef installiert: /usr/local/bin/cyberchef"
}

install_zui() {
  if find_tool zui >/dev/null; then
    echo "[OK] zui ist bereits installiert ($(find_tool zui))."
    return 0
  fi
  echo "[INSTALL] Zui (.deb von brimdata/zui GitHub Releases) …"
  if [ "${DRY_RUN}" -eq 1 ]; then
    echo "[dry-run] Download zui_*_amd64.deb von https://api.github.com/repos/brimdata/zui/releases/latest & dpkg -i"
    return 0
  fi
  if [ "$(uname -m)" != "x86_64" ]; then
    echo "[HINWEIS] Automatischer Zui-Download nur für x86_64 – manuell: https://www.brimdata.io/download/" >&2
    return 0
  fi
  apt_update_once
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends curl jq
  local dl_url tmp_deb
  dl_url="$(curl -fsSL https://api.github.com/repos/brimdata/zui/releases/latest | jq -r '.assets[] | select(.name | test("amd64\\.deb$")) | .browser_download_url' | head -n 1)"
  if [ -z "${dl_url}" ]; then
    echo "[HINWEIS] Zui-.deb nicht gefunden – manuell: https://www.brimdata.io/download/" >&2
    return 0
  fi
  tmp_deb="$(mktemp /tmp/zui-XXXXXX.deb)"
  trap 'rm -f "${tmp_deb}"' RETURN
  curl -fsSL "${dl_url}" -o "${tmp_deb}"
  dpkg -i "${tmp_deb}" || apt-get install -f -y
  echo "[OK] Zui installiert."
}

install_networkminer() {
  if find_tool networkminer >/dev/null; then
    echo "[OK] networkminer ist bereits installiert ($(find_tool networkminer))."
    return 0
  fi
  echo "[INSTALL] NetworkMiner (Mono-Runtime + ZIP unter /opt/networkminer) …"
  if [ "${DRY_RUN}" -eq 1 ]; then
    echo "[dry-run] apt-get install -y mono-complete unzip curl && Download NetworkMiner -> /opt/networkminer + Wrapper"
    return 0
  fi
  apt_update_once
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends mono-complete unzip curl
  local tmp_zip exe_path
  tmp_zip="$(mktemp /tmp/networkminer-XXXXXX.zip)"
  trap 'rm -f "${tmp_zip}"' RETURN
  if curl -fsSL "https://www.netresec.com/?download=NetworkMiner" -o "${tmp_zip}" && unzip -tq "${tmp_zip}" >/dev/null 2>&1; then
    mkdir -p /opt/networkminer
    unzip -qo "${tmp_zip}" -d /opt/networkminer
    exe_path="$(find /opt/networkminer -maxdepth 3 -name 'NetworkMiner.exe' | head -n 1)"
    if [ -n "${exe_path}" ]; then
      cat > /usr/local/bin/networkminer <<EOF
#!/usr/bin/env bash
exec mono "${exe_path}" "\$@"
EOF
      chmod 0755 /usr/local/bin/networkminer
      echo "[OK] NetworkMiner installiert: /usr/local/bin/networkminer"
      return 0
    fi
  fi
  echo "[HINWEIS] Automatischer NetworkMiner-Download blockiert – manuell: https://www.netresec.com/?page=NetworkMiner" >&2
}

install_one() {
  case "$1" in
    tshark|tcpdump|suricata|jq|wireshark)
      apt_update_once
      install_apt_pkg "$1"
      ;;
    zeek) install_zeek ;;
    cyberchef) install_cyberchef ;;
    zui) install_zui ;;
    networkminer) install_networkminer ;;
    *)
      echo "Unbekanntes Werkzeug: $1" >&2
      exit 2
      ;;
  esac
}

if [ "${MODE}" = "check" ]; then
  print_status
  exit 0
fi

require_root "$@"

case "${MODE}" in
  cli)
    for t in tshark tcpdump suricata jq zeek; do install_one "${t}"; done
    ;;
  all)
    for t in tshark tcpdump suricata jq zeek wireshark zui networkminer cyberchef; do install_one "${t}"; done
    ;;
  single)
    install_one "${SINGLE_TOOL}"
    ;;
esac

print_status
