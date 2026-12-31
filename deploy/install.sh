#!/usr/bin/env bash
set -euo pipefail

# AgentDeck installer (Debian/Ubuntu/systemd)
# Usage: sudo ./deploy/install.sh [allowed_user] [port] [pam|local]

ALLOWED_USER="${1:-dots}"
PORT="${2:-8787}"
AUTH_MODE="${3:-pam}"
INSTALL_DIR="/opt/agentdeck"
CONFIG_DIR="/etc/agentdeck"
LOG_DIR="/var/log/agentdeck"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (sudo ./deploy/install.sh [allowed_user] [port] [pam|local])." >&2
  exit 1
fi

if [[ "${AUTH_MODE}" != "pam" && "${AUTH_MODE}" != "local" ]]; then
  echo "Invalid auth mode '${AUTH_MODE}'. Use 'pam' or 'local'." >&2
  exit 1
fi

if ! id -u "${ALLOWED_USER}" >/dev/null 2>&1; then
  echo "Linux user '${ALLOWED_USER}' does not exist." >&2
  exit 1
fi

echo "Installing AgentDeck v1.1.0 to ${INSTALL_DIR} (auth_mode=${AUTH_MODE}, port=${PORT}, user=${ALLOWED_USER})..."
mkdir -p "${INSTALL_DIR}" "${CONFIG_DIR}" "${LOG_DIR}"
rm -rf "${INSTALL_DIR}/agentdeck"
cp -r "${SRC_DIR}/agentdeck" "${INSTALL_DIR}/agentdeck"
cp "${SRC_DIR}/pyproject.toml" "${SRC_DIR}/README.md" "${INSTALL_DIR}/"

chmod 0750 "${CONFIG_DIR}" "${LOG_DIR}"

if [[ ! -f "${CONFIG_DIR}/config.toml" ]]; then
  if [[ "${AUTH_MODE}" == "pam" ]]; then
    PYTHONPATH="${INSTALL_DIR}" python3 -m agentdeck init-config \
      -o "${CONFIG_DIR}/config.toml" \
      --auth-mode pam \
      --allowed-users "${ALLOWED_USER}" \
      --host 127.0.0.1 \
      --port "${PORT}"
    chown root:root "${CONFIG_DIR}/config.toml"
    chmod 0600 "${CONFIG_DIR}/config.toml"
  else
    PYTHONPATH="${INSTALL_DIR}" python3 -m agentdeck init-config \
      -o "${CONFIG_DIR}/config.toml" \
      --auth-mode local \
      --username "${ALLOWED_USER}" \
      --cwd "/home/${ALLOWED_USER}" \
      --host 127.0.0.1 \
      --port "${PORT}"
    chown -R "${ALLOWED_USER}:${ALLOWED_USER}" "${INSTALL_DIR}" "${LOG_DIR}"
    chown "${ALLOWED_USER}:${ALLOWED_USER}" "${CONFIG_DIR}/config.toml"
    chmod 0600 "${CONFIG_DIR}/config.toml"
  fi
else
  echo "Existing ${CONFIG_DIR}/config.toml preserved."
fi

if [[ "${AUTH_MODE}" == "pam" ]]; then
  cp "${SRC_DIR}/deploy/agentdeck.service" /etc/systemd/system/agentdeck.service
else
  sed "s/^User=.*/User=${ALLOWED_USER}/; s/^Group=.*/Group=${ALLOWED_USER}/" \
    "${SRC_DIR}/deploy/agentdeck-local.service" > /etc/systemd/system/agentdeck.service
fi

systemctl daemon-reload
systemctl enable --now agentdeck.service
systemctl --no-pager status agentdeck.service || true

echo ""
echo "AgentDeck is running on http://127.0.0.1:${PORT} (auth_mode=${AUTH_MODE})"
echo "Next: point your Nginx subpath (see deploy/nginx-subpath.conf) to http://127.0.0.1:${PORT}/ and reload nginx."
