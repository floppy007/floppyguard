#!/usr/bin/env bash
# FloppyGuard installer
# Usage: curl -fsSL https://raw.githubusercontent.com/floppy007/floppyguard/master/scripts/install.sh | bash

set -euo pipefail

REPO="https://github.com/floppy007/floppyguard.git"
BRANCH="master"
INSTALL_DIR="/var/www/floppyguard"
DATA_DIR="/data"
LE_DIR="/opt/npm/letsencrypt"
SERVICE_NAME="floppyguard-backend"
NGINX_SITE="floppyguard"
BACKEND_PORT=3300
ADMIN_PORT=81
NODE_MIN_VERSION="22.22.2"
NPM_VERSION="12.0.2"
YARN_VERSION="1.22.22"
DOMAIN="${FG_DOMAIN:-}"
SSL="${FG_SSL:-false}"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()    { echo -e "${CYAN}[*]${NC} $*"; }
ok()      { echo -e "${GREEN}[✓]${NC} $*"; }
warn()    { echo -e "${YELLOW}[!]${NC} $*"; }
die()     { echo -e "${RED}[✗]${NC} $*" >&2; exit 1; }

version_at_least() {
    [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n 1)" = "$2" ]
}

require_root() {
    [ "$(id -u)" -eq 0 ] || die "This script must be run as root (sudo)."
}

check_os() {
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        case "$ID" in
            debian|ubuntu|raspbian) ok "Detected: $PRETTY_NAME" ;;
            *) warn "Untested OS: $PRETTY_NAME — proceeding anyway" ;;
        esac
    fi
}

ask_domain() {
    # Skip prompt if already set via env vars (FG_DOMAIN / FG_SSL)
    if [ -n "${DOMAIN}" ]; then
        ok "Domain: ${DOMAIN} (from FG_DOMAIN)"
        if [ "${SSL}" = "true" ]; then
            ok "SSL: Let's Encrypt enabled (from FG_SSL)"
        fi
        return
    fi

    echo ""
    echo -e "${CYAN}Domain configuration${NC}"
    echo -e "Enter the domain for the admin UI (e.g. floppyguard.example.com)"
    echo -e "Leave empty to use IP:${ADMIN_PORT} only."
    echo -n "> "

    if [ -t 0 ] || tty -s 2>/dev/null; then
        read -r DOMAIN
    else
        read -r DOMAIN </dev/tty 2>/dev/null || DOMAIN=""
    fi
    DOMAIN="${DOMAIN// /}"

    if [ -n "${DOMAIN}" ]; then
        ok "Domain: ${DOMAIN}"
        echo -e "Set up SSL via Let's Encrypt? [y/N] "
        echo -n "> "
        local ssl_answer=""
        if [ -t 0 ] || tty -s 2>/dev/null; then
            read -r ssl_answer
        else
            read -r ssl_answer </dev/tty 2>/dev/null || ssl_answer="n"
        fi
        if [[ "${ssl_answer,,}" == "y" ]]; then
            SSL=true
            ok "SSL: Let's Encrypt enabled"
        fi
    else
        warn "No domain — admin UI will be available on port ${ADMIN_PORT} only"
    fi
    echo ""
}

install_prereqs() {
    info "Checking prerequisites..."
    local pkgs=()

    command -v nginx   >/dev/null 2>&1 || pkgs+=(nginx)
    command -v nft     >/dev/null 2>&1 || pkgs+=(nftables)
    command -v wg      >/dev/null 2>&1 || pkgs+=(wireguard-tools)
    command -v git     >/dev/null 2>&1 || pkgs+=(git)
    command -v certbot >/dev/null 2>&1 || pkgs+=(certbot)
    # curl + gpg: the application updater (scripts/update.sh) needs both (health check, release signature)
    command -v curl    >/dev/null 2>&1 || pkgs+=(curl)
    command -v gpg     >/dev/null 2>&1 || pkgs+=(gnupg)

    if [ ${#pkgs[@]} -gt 0 ]; then
        info "Installing: ${pkgs[*]}"
        DEBIAN_FRONTEND=noninteractive apt-get update -qq 2>/dev/null || {
            warn "apt-get update had errors — removing broken mirror files and retrying..."
            # Remove vendor-specific mirror overrides (Hetzner, etc.) that may be
            # out of sync; the base debian.sources / sources.list already covers
            # the same suites so removing extras is safe.
            find /etc/apt/sources.list.d/ -name "*hetzner*" -o -name "*mirror*" \
                2>/dev/null | xargs rm -f 2>/dev/null || true
            # Also patch any remaining mirror refs in legacy sources.list
            sed -i 's|http://mirror\.[^ ]*|http://deb.debian.org/debian|g' \
                /etc/apt/sources.list 2>/dev/null || true
            DEBIAN_FRONTEND=noninteractive apt-get update -qq
        }
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${pkgs[@]}"
    fi

    # Node.js 22.22.2+ is required by npm 12 and the current dependency set.
    local node_version=""
    if command -v node >/dev/null 2>&1; then
        node_version="$(node -p 'process.versions.node')"
    fi
    if [ -z "${node_version}" ] || ! version_at_least "${node_version}" "${NODE_MIN_VERSION}"; then
        info "Installing Node.js 22 LTS (minimum ${NODE_MIN_VERSION})..."
        curl -fsSL https://deb.nodesource.com/setup_22.x | bash - >/dev/null 2>&1
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nodejs
    fi
    node_version="$(node -p 'process.versions.node')"
    version_at_least "${node_version}" "${NODE_MIN_VERSION}" || die "Node.js ${NODE_MIN_VERSION}+ is required; found ${node_version}"
    ok "Node $(node --version)"

    if [ "$(npm --version)" != "${NPM_VERSION}" ]; then
        info "Installing npm ${NPM_VERSION}..."
        npm install -g "npm@${NPM_VERSION}" --silent
    fi
    ok "npm $(npm --version)"

    # Yarn Classic is pinned because the committed lockfiles use Yarn v1 format.
    if ! command -v yarn >/dev/null 2>&1 || [ "$(yarn --version)" != "${YARN_VERSION}" ]; then
        info "Installing Yarn ${YARN_VERSION}..."
        npm install -g "yarn@${YARN_VERSION}" --silent
    fi
    ok "Yarn $(yarn --version)"
}

clone_or_update() {
    if [ -d "${INSTALL_DIR}/.git" ]; then
        info "Updating existing installation at ${INSTALL_DIR}..."
        git -C "${INSTALL_DIR}" fetch origin "${BRANCH}" -q
        git -C "${INSTALL_DIR}" reset --hard "origin/${BRANCH}" -q
    else
        info "Cloning FloppyGuard to ${INSTALL_DIR}..."
        git clone --branch "${BRANCH}" --depth 1 "${REPO}" "${INSTALL_DIR}" -q
    fi
    ok "Source at ${INSTALL_DIR}"
}

build() {
    # Strictly from the lockfiles (never re-resolved), errors stay visible.
    info "Installing backend dependencies..."
    (cd "${INSTALL_DIR}/backend" && yarn install --frozen-lockfile --silent) || die "Backend dependencies could not be installed from backend/yarn.lock"

    info "Installing frontend dependencies..."
    (cd "${INSTALL_DIR}/frontend" && yarn install --frozen-lockfile --silent) || die "Frontend dependencies could not be installed from frontend/yarn.lock"

    # Refuse to continue when a package with a known security fix is older than its patched version.
    node "${INSTALL_DIR}/scripts/check-dependency-floor.mjs" backend frontend || die "Installed dependencies are below the security minimum (see above)"
    ok "Dependencies match the lockfiles and the security minimums"

    info "Building frontend..."
    (cd "${INSTALL_DIR}/frontend" && yarn build)
    ok "Frontend built to ${INSTALL_DIR}/frontend/dist"
}

install_logrotate() {
    # Rotates the per-host access/error logs and fg-geo-blocked.log (country filter statistics).
    # delaycompress matters: the statistics reader finishes the previous file as <name>.1 after a rotation.
    info "Writing logrotate config..."
    cat > /etc/logrotate.d/floppyguard <<'EOF'
/data/logs/*.log {
    daily
    missingok
    rotate 14
    compress
    delaycompress
    notifempty
    sharedscripts
    postrotate
        nginx -s reopen 2>/dev/null || true
    endscript
}
EOF
    ok "logrotate for ${DATA_DIR}/logs"
}

setup_data_dirs() {
    info "Creating data directories..."
    mkdir -p "${DATA_DIR}/nginx/proxy_host" "${DATA_DIR}/nginx/redirection_host" \
             "${DATA_DIR}/nginx/stream" "${DATA_DIR}/nginx/dead_host" \
             "${DATA_DIR}/nginx/access" "${DATA_DIR}/nginx/temp" \
             "${DATA_DIR}/logs" "${LE_DIR}"
    ok "Data dirs at ${DATA_DIR}"
}

write_env() {
    local env_file="${INSTALL_DIR}/backend/.env"
    if [ -f "${env_file}" ]; then
        warn ".env already exists — skipping"
        return
    fi

    info "Writing default .env (SQLite)..."
    cat > "${env_file}" <<EOF
# FloppyGuard backend configuration

# --- SQLite (default) ---
DB_SQLITE_FILE=/data/database.sqlite

# --- MySQL ---
# DB_MYSQL_HOST=127.0.0.1
# DB_MYSQL_PORT=3306
# DB_MYSQL_USER=floppyguard
# DB_MYSQL_PASSWORD=changeme
# DB_MYSQL_NAME=floppyguard

# --- PostgreSQL ---
# DB_POSTGRES_HOST=127.0.0.1
# DB_POSTGRES_PORT=5432
# DB_POSTGRES_USER=floppyguard
# DB_POSTGRES_PASSWORD=changeme
# DB_POSTGRES_NAME=floppyguard

PORT=${BACKEND_PORT}
WG_CONF_DIR=/etc/wireguard

# --- WireGuard peer config defaults ---
WG_HUB_HOST=${DOMAIN:-$(hostname -f)}
# WG_DNS=10.10.0.1,1.1.1.1
EOF
    # Holds the DB password once MySQL/Postgres is configured: root-only.
    chmod 600 "${env_file}"
    ok ".env written"
}

install_systemd() {
    local unit_file="/etc/systemd/system/${SERVICE_NAME}.service"

    # Detect MariaDB/MySQL — add service dependency and ensure /run/mysqld
    # exists at boot.  LXC containers often break systemd-tmpfiles UID checks,
    # so the standard mariadb.conf tmpfiles rule silently fails and MariaDB
    # cannot start (missing socket directory).
    local db_after="network.target"
    local db_wants=""
    if systemctl list-unit-files mariadb.service >/dev/null 2>&1; then
        db_after="network.target mariadb.service"
        db_wants="Wants=mariadb.service"
        ensure_mysql_rundir
    elif systemctl list-unit-files mysql.service >/dev/null 2>&1; then
        db_after="network.target mysql.service"
        db_wants="Wants=mysql.service"
    fi

    if [ ! -f "${unit_file}" ]; then
        info "Installing systemd unit..."
        cat > "${unit_file}" <<EOF
[Unit]
Description=FloppyGuard Backend
After=${db_after}
${db_wants}

[Service]
Type=simple
User=root
WorkingDirectory=${INSTALL_DIR}/backend
# Without NODE_ENV the backend reads config/default.json (docker-compose dev config, MySQL host "db")
# and never reaches the database configured in .env.
Environment=NODE_ENV=production
EnvironmentFile=${INSTALL_DIR}/backend/.env
ExecStart=/usr/bin/node index.js
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=floppyguard-backend

[Install]
WantedBy=multi-user.target
EOF
    fi

    # Units written by older installers lack NODE_ENV: the backend then ignores .env (see above).
    if ! grep -q '^Environment=NODE_ENV=' "${unit_file}"; then
        info "Adding NODE_ENV=production to the existing systemd unit..."
        sed -i '/^\[Service\]/a Environment=NODE_ENV=production' "${unit_file}"
        systemctl daemon-reload
        systemctl restart "${SERVICE_NAME}" || true
        ok "systemd unit repaired"
    fi

    systemctl daemon-reload
    systemctl enable "${SERVICE_NAME}" -q
    systemctl restart "${SERVICE_NAME}"
    ok "Backend started (systemd: ${SERVICE_NAME})"
}

ensure_mysql_rundir() {
    # In LXC/container environments systemd-tmpfiles often cannot create
    # /run/mysqld due to UID-mapping conflicts.  Install a tiny oneshot
    # service that creates the directory before MariaDB starts.
    local rundir_unit="/etc/systemd/system/mariadb-rundir.service"
    if [ -f "${rundir_unit}" ]; then return; fi

    info "Installing mariadb-rundir helper (LXC safety net)..."
    cat > "${rundir_unit}" <<EOF
[Unit]
Description=Create /run/mysqld directory for MariaDB
Before=mariadb.service
ConditionPathIsDirectory=!/run/mysqld

[Service]
Type=oneshot
ExecStart=/bin/mkdir -p /run/mysqld
ExecStartPost=/bin/chown mysql:mysql /run/mysqld
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable mariadb-rundir.service -q
    ok "mariadb-rundir.service installed"
}

install_nginx() {
    local site_file="/etc/nginx/sites-available/${NGINX_SITE}"

    # Remove default nginx site if present
    rm -f /etc/nginx/sites-enabled/default

    info "Writing nginx config..."
    cat > "${site_file}" <<EOF
server {
    listen ${ADMIN_PORT};
    listen [::]:${ADMIN_PORT};
    ${DOMAIN:+server_name ${DOMAIN};}

    root ${INSTALL_DIR}/frontend/dist;
    index index.html;

    # The SPA bundles are large text assets: compress them (the stock Debian
    # nginx.conf only enables gzip for text/html).
    gzip on;
    gzip_vary on;
    gzip_proxied any;
    gzip_comp_level 6;
    gzip_types text/css application/javascript text/javascript application/json image/svg+xml;

    # Clickjacking + strict CSP (F-42): the admin UI must never be framed and runs
    # only its own scripts (boot.js instead of an inline script). Set per location (not on
    # the server) so /api/ keeps only the backend's own headers; repeated in
    # every location that has its own add_header (nginx does not inherit then).
    location = /index.html {
        add_header Cache-Control "no-store, no-cache, must-revalidate";
        add_header X-Frame-Options DENY always;
        add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" always;
        add_header X-Content-Type-Options nosniff always;
        add_header Referrer-Policy strict-origin-when-cross-origin always;
        expires 0;
    }

    # Vite bundles are content-hashed: cache them for good instead of
    # revalidating ~1.7 MB on every load. No index.html fallback here, so a
    # chunk from an old build is a plain 404 (never cached: no "always").
    location /assets/ {
        add_header Cache-Control "public, max-age=31536000, immutable";
        add_header X-Frame-Options DENY always;
        add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" always;
        add_header X-Content-Type-Options nosniff always;
        add_header Referrer-Policy strict-origin-when-cross-origin always;
        try_files \$uri =404;
    }

    location / {
        add_header X-Frame-Options DENY always;
        add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" always;
        add_header X-Content-Type-Options nosniff always;
        add_header Referrer-Policy strict-origin-when-cross-origin always;
        try_files \$uri \$uri/ /index.html;
    }

    location /api/ {
        proxy_pass http://127.0.0.1:${BACKEND_PORT}/api/;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header Connection "";
    }
}
EOF

    # Domain: add HTTP→HTTPS redirect + port-80 block
    if [ -n "${DOMAIN}" ]; then
        cat >> "${site_file}" <<EOF

server {
    listen 80;
    listen [::]:80;
    server_name ${DOMAIN};
    return 301 https://\$host\$request_uri;
}
EOF
        ok "Domain ${DOMAIN} configured (HTTP → HTTPS redirect)"
    fi

    ln -sf "${site_file}" "/etc/nginx/sites-enabled/${NGINX_SITE}"

    # Every reload (host save, certificate renewal) leaves the old workers
    # running until their last connection ends — behind long-lived websockets
    # that is hours. Bound it (main context, so nginx.conf itself).
    if ! grep -qE '^\s*worker_shutdown_timeout' /etc/nginx/nginx.conf; then
        sed -i '0,/^\s*worker_processes[^;]*;/s//&\nworker_shutdown_timeout 30s;/' /etc/nginx/nginx.conf
        grep -qE '^\s*worker_shutdown_timeout' /etc/nginx/nginx.conf || \
            warn "worker_shutdown_timeout not set — add 'worker_shutdown_timeout 30s;' to /etc/nginx/nginx.conf"
    fi

    nginx -t && nginx -s reload
    ok "nginx configured"

    # SSL via Let's Encrypt
    if [ "${SSL}" = true ] && [ -n "${DOMAIN}" ]; then
        info "Requesting Let's Encrypt certificate for ${DOMAIN}..."
        certbot --nginx -d "${DOMAIN}" --non-interactive --agree-tos \
            --register-unsafely-without-email --redirect 2>&1 | tail -5 || \
            warn "certbot failed — run manually: certbot --nginx -d ${DOMAIN}"
        ok "SSL certificate installed"
    fi
}

print_summary() {
    local url
    if [ -n "${DOMAIN}" ] && [ "${SSL}" = true ]; then
        url="https://${DOMAIN}"
    elif [ -n "${DOMAIN}" ]; then
        url="http://${DOMAIN}:${ADMIN_PORT}"
    else
        url="http://$(hostname -I | awk '{print $1}'):${ADMIN_PORT}"
    fi

    echo ""
    echo -e "${GREEN}╔══════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}║     FloppyGuard installed successfully   ║${NC}"
    echo -e "${GREEN}╚══════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "  Admin UI:  ${CYAN}${url}${NC}"
    echo -e "  Config:    ${INSTALL_DIR}/backend/.env"
    echo -e "  Logs:      journalctl -u ${SERVICE_NAME} -f"
    echo ""
    echo -e "  First start:    open the Admin UI and create the first administrator account"
    echo -e "  ${YELLOW}Do this right away – until then anyone who reaches port ${ADMIN_PORT} can claim the instance.${NC}"
    echo ""
}

require_root
check_os
ask_domain
install_prereqs
clone_or_update
build
setup_data_dirs
write_env
install_systemd
install_nginx
install_logrotate
print_summary
