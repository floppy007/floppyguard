# FloppyGuard Operations Runbook

Stand: 2026-08-23

## Daily Commands

```bash
# Health check
systemctl status floppyguard-backend
./scripts/check-production-routes

# Live logs
journalctl -u floppyguard-backend -f

# nginx status
nginx -t
```

## Restart Backend

```bash
systemctl restart floppyguard-backend
journalctl -u floppyguard-backend -n 20 --no-pager
```

## Reload nginx

```bash
nginx -t && nginx -s reload
```

## nginx-Basiskonfiguration (Hub, nicht im Repo)

`/etc/nginx/conf.d/floppyguard.conf` ist auf dem Hub von Hand gepflegt (Neuinstallationen schreiben stattdessen die Site-Datei aus `scripts/install.sh`). Stand seit v2.7.1 (F-42):

- **Echte Client-IP:** `set_real_ip_from` nur `127.0.0.1` und `::1` mit `real_ip_header X-Real-IP`. Die Admin-Oberfläche (Port 81) liegt hinter dem Proxy-Host `proxy.comnic.de` (127.0.0.1) und bekommt so die echte IP – nötig für Login-Limit, fail2ban (`admin_access.log`) und Audit-Log. Keine ganzen Privatnetze eintragen: sonst kann jedes VPN-/Standortgerät per `X-Real-IP` eine beliebige IP vortäuschen (IP-Freigaben, Länder-Filter, Limits). Hosts hinter dem Cloudflare-Proxy regeln das im eigenen Server-Block (`templates/_cloudflare_real_ip.conf`).
- **Security-Header der Oberfläche:** In `location /` und `location = /index.html` (nginx erbt `add_header` nicht in Locations mit eigenem `add_header`) dieselbe CSP wie die API: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`, dazu `X-Frame-Options DENY`, `nosniff`, `Referrer-Policy strict-origin-when-cross-origin`. Darum keine Inline-Skripte in `frontend/index.html` – das Start-Skript liegt in `frontend/public/boot.js`.
- Prüfen: `curl -sI https://proxy.comnic.de/ | grep -i content-security` und in `/data/logs/admin_access.log` stehen echte IPs statt `127.0.0.1`.

## fail2ban-Jails (Hub, nicht im Repo)

fail2ban ist auf dem Hub von Hand eingerichtet (`/etc/fail2ban/jail.local`, `/etc/fail2ban/jail.d/`, `/etc/fail2ban/filter.d/`). Sperr-Aktion überall `nftables` (eigene Tabelle `inet f2b-table`, nur die genannten Ports). Nie `nft -f` zum Aufräumen verwenden, Sperren nur über `fail2ban-client`.

| Jail | Log | Filter (Kern) | Regel |
|---|---|---|---|
| `floppyguard-auth` | `/data/logs/admin_access.log` | `POST /api/tokens` mit 401/403 | 10 in 5 min -> 1 h, Port 81 |
| `nginx-admin-botscan` | `/data/logs/admin_access.log` | Scanner-Pfade | 5 in 10 min -> 24 h, Port 81 |
| `seerr-auth` | `/data/logs/proxy-host-30_access.log` | `POST /api/v1/auth/local` oder `/api/v1/auth/jellyfin` mit 401/403 | 5 in 10 min -> 1 h, Ports 80/443 |
| `sshd` | systemd-Journal | Standard | 5 -> 24 h |

**`seerr-auth`** (seit 02.12.2026): schützt Seerr (`overseerr.comnic.de`, FloppyGuard-Proxy-Host 30) gegen Passwort-Raten, seit F-66 melden sich Emby-Nutzer dort mit ihrem Emby-Passwort an. Seerr antwortet bei falschem Passwort mit `403 {"message":"Access denied."}`. Plex-Anmeldungen (`/api/v1/auth/plex`, Token von plex.tv) werden nicht gezählt. Der Proxy-Host selbst bleibt FloppyGuard-verwaltet und wird dafür nicht geändert; ändert sich seine ID, `logpath` im Jail anpassen.

- Dateien: `/etc/fail2ban/filter.d/seerr-auth.conf`, `/etc/fail2ban/jail.d/seerr-auth.conf`.
- Ausgenommen (`ignoreip`): `127.0.0.1/8`, `::1`, `88.134.46.116` (Florian), Hetzner `95.216.66.192/26` und `2a01:4f9:2b:307::/64`, VPN/Ops `10.10.0.0/24`, `10.10.10.0/24`, `10.3.10.0/24`, `192.168.11.0/24`.
- Filter prüfen: `fail2ban-regex /data/logs/proxy-host-30_access.log /etc/fail2ban/filter.d/seerr-auth.conf`
- Status und Entsperren: `fail2ban-client status seerr-auth`, `fail2ban-client set seerr-auth unbanip <IP>`
- Nach Änderungen: `fail2ban-client -t && fail2ban-client reload` (bestehende Sperren bleiben erhalten).

## View Logs

```bash
# Backend (systemd journal)
journalctl -u floppyguard-backend -f
journalctl -u floppyguard-backend --since "1 hour ago"

# nginx per proxy host
tail -f /data/logs/proxy-host-<id>_access.log
tail -f /data/logs/proxy-host-<id>_error.log

# nginx fallback
tail -f /data/logs/fallback_http_access.log
tail -f /var/log/nginx/error.log
```

## Rebuild Frontend

```bash
cd /var/www/floppyguard/frontend
corepack yarn build
# nginx serves dist/ immediately — no reload needed
```

## Release-Version erhöhen

Bei jedem Versionsbump müssen `backend/package.json`, `frontend/package.json`, das README-Badge und `CHANGELOG.md` dieselbe Version enthalten. Alle Änderungen eines Kalendertags werden in einer gemeinsamen Version und einem gemeinsamen Commit gebündelt. Anschließend den Produktions-Build erzeugen, damit die neue Frontend-Version ausgeliefert wird:

```bash
cd /var/www/floppyguard/frontend
corepack yarn build
```

Die Backend-Version wird beim Start eingelesen. Deshalb danach den Dienst neu starten und den laufenden API-Wert prüfen:

```bash
systemctl restart floppyguard-backend
curl -fsS http://127.0.0.1:3300/api/
```

Erst abschließen, wenn `version.major`, `version.minor` und `version.revision` die erhöhte Version ergeben.

## Installationspfad bei Abhängigkeitsupdates

Bei Änderungen an Abhängigkeiten, Lockfiles, dem Paketmanager oder den Node-Anforderungen muss vor dem Release immer der Installationspfad geprüft werden. Falls nötig, `scripts/install.sh` und die manuellen Schritte im README gemeinsam anpassen. Neue Installationen müssen Node 22.22.2+, npm 12.0.2 und Yarn 1.22.22 verwenden, die committed `yarn.lock`-Dateien mit `yarn install --frozen-lockfile` installieren und anschließend einen frischen Installationslauf sowie den Frontend-Build verifizieren.

## Kontrolliertes Anwendungsupdate

Im Dashboard erscheint für Administratoren ein Hinweis, sobald die Versionsprüfung ein neues GitHub-Release erkennt. Das Update wird anschließend bewusst unter **Settings → Anwendungsupdate** gestartet; es gibt keine automatische Installation.

`POST /api/version/update` ist ausschließlich für Administratoren verfügbar. Es startet `scripts/update.sh` in einer separaten transienten systemd-Unit, damit der Backend-Neustart den laufenden Updateprozess nicht beendet. Das Script akzeptiert nur den fest hinterlegten Upstream `floppy007/floppyguard`, lädt den aktuell ausgecheckten Branch, verwendet ausschließlich einen Fast-Forward-Merge und verwirft daher niemals lokale Änderungen. Danach installiert es beide Lockfiles, baut das Frontend, startet `floppyguard-backend` neu und prüft `http://127.0.0.1:3300/api/`.

Fortschritt: `/var/lib/floppyguard/update-status.json` · Log: `/var/lib/floppyguard/update.log`

Bei einem fehlgeschlagenen Merge zuerst den lokalen Git-Status prüfen und die Änderungen bewusst sichern oder bereinigen. Nicht mit `git reset --hard` im Produktivverzeichnis arbeiten.

## Check Health Manually

```bash
# Backend API
curl -s http://127.0.0.1:3300/ | head -3

# Admin UI
curl -so /dev/null -w "%{http_code}" http://127.0.0.1:81/
```

## Anmeldung über den Anbieter (SSO)

Seit 2.2.1 kann man sich neben Passwort und 2FA auch über einen
OpenID-Connect-Anbieter anmelden. Hier ist das Authentik unter
`https://sso.comnic-it.de`.

**Grundsatz: Es gibt genau eine Gruppe.** Wer in `SEC-FloppyGuard-Admins` ist,
darf herein und ist Administrator. Fehlt die Gruppe, wird die Anmeldung
abgewiesen. Ein Konto wird bei der ersten Anmeldung selbst angelegt - ohne
Passwort-Datensatz, es kann sich also ausschließlich über den Anbieter anmelden.
Eine lokal eingerichtete 2FA wird bei diesem Weg **nicht** zusätzlich abgefragt;
die Faktoren verwaltet der Anbieter.

### Konfiguration

Alles steht in `/data/oidc.json` (Rechte 0600, liegt bewusst neben
`keys.json` im dauerhaften Datenverzeichnis, nicht im Code):

```json
{
  "enabled": true,
  "label": "Mit COMNIC-Konto anmelden",
  "issuer": "https://sso.comnic-it.de/application/o/floppyguard/",
  "client_id": "...",
  "client_secret": "...",
  "redirect_uri": "https://proxy.comnic.de/api/oidc/callback",
  "required_group": "SEC-FloppyGuard-Admins",
  "groups_claim": "groups",
  "scopes": "openid profile email",
  "expiry": "1d"
}
```

Die Datei wird bei jeder Anfrage über ihren Zeitstempel geprüft - eine Änderung
greift ohne Neustart. `enabled: false` oder eine fehlende Datei blendet den
Knopf auf der Anmeldeseite aus; das Passwortformular bleibt immer da.

### Endpunkte

| Endpunkt | Zweck |
|---|---|
| `GET /api/oidc/status` | Sagt der Anmeldeseite, ob der Knopf erscheint. Ohne Token aufrufbar. |
| `GET /api/oidc/start` | Leitet zum Anbieter weiter (PKCE S256). Auch die Startadresse der Kachel im Anbieter-Dashboard. |
| `GET /api/oidc/callback` | Rückweg. Muss im Anbieter als Rückleit-Adresse eingetragen sein. |
| `POST /api/oidc/exchange` | Gibt das Ergebnis der Anmeldung genau einmal an die Anmeldeseite heraus. |

### Wie das Token in den Browser kommt

`/api/oidc/start` legt `state` und PKCE-Prüfwert verschlüsselt in das
HttpOnly-Cookie `fg_oidc_flow`. Der Rückweg wird nur angenommen, wenn genau
dieses Cookie mitkommt und der `state` passt - eine Callback-Adresse, die in
einem anderen Browser geöffnet wird, führt also zu `sso_error=expired`.
Nach erfolgreicher Anmeldung legt der Rückweg das Ergebnis für 60 Sekunden in
das HttpOnly-Cookie `fg_oidc_result` und leitet auf `/login#sso=done`. Die
Anmeldeseite holt das Token per `POST /api/oidc/exchange` ab. Ein Token in der
Adresse wird nie übernommen, und Fehlertexte kommen nur als feste Codes.

Das SSO-Token trägt die Laufzeit der Anbieter-Anmeldung (`expiry` aus
`oidc.json`). Verlängerungen über `GET /api/tokens` reichen nie darüber hinaus;
danach muss der Benutzer erneut über den Anbieter, der dabei die Gruppe neu
prüft. Wer sofort gesperrt werden soll, wird in FloppyGuard deaktiviert.

### Wenn es nicht geht

```bash
# Ist die Konfiguration gültig und aktiv?
curl -s http://127.0.0.1:3300/api/oidc/status

# Wird eine brauchbare Adresse zum Anbieter gebaut?
curl -s -o /dev/null -w '%{redirect_url}\n' http://127.0.0.1:3300/api/oidc/start

# Was sagt das Protokoll zur letzten Anmeldung?
journalctl -u floppyguard-backend -n 50 --no-pager | grep OIDC
```

Die Fehler landen als `#sso_error=...` auf der Anmeldeseite:

| Code | Bedeutung |
|---|---|
| `unconfigured` | `/data/oidc.json` fehlt, ist unvollständig oder `enabled: false`. |
| `denied` | Der Anbieter hat abgebrochen (z. B. Zustimmung verweigert). |
| `invalid` | Rückmeldung ohne `code`/`state`. |
| `expired` | Anmeldung älter als zehn Minuten, in einem anderen Browser begonnen, oder Backend zwischendurch neu gestartet. |
| `rejected` | Angemeldet, aber abgewiesen; `reason=group\|disabled\|noemail` nennt den Grund. |
| `failed` | Technischer Fehler beim Anbieter (auch Zeitüberschreitung nach 10 s), siehe Protokoll. |

Ein `state` ist genau einmal verwendbar und zehn Minuten gültig. Der Schlüssel
für das Cookie lebt nur im Prozess; ein Neustart mitten in einer Anmeldung
bedeutet also nur, dass sie wiederholt werden muss.

## API-Schlüssel

Angelegt und widerrufen werden sie unter Einstellungen -> API-Schlüssel, nie direkt in der Datenbank. Gespeichert ist nur der SHA-256 (Tabelle `api_key`), ein verlorener Schlüssel lässt sich nicht wiederherstellen: widerrufen und neu anlegen.

- Wirksam ist immer das schwächere von Schlüssel und Besitzer. Wird der Besitzer herabgestuft, deaktiviert oder gelöscht, gilt das sofort auch für seine Schlüssel. Eine Passwortänderung widerruft Schlüssel nicht.
- Erreichbar sind nur die sechs Bereiche unter `/api/nginx/` (`backend/lib/api-key.js`, `SECTION_PATHS`), dazu `GET /api/tokens`, `/api/schema` und `/api/`. Neue Routen sind für Schlüssel automatisch gesperrt.
- Die IP-Bindung prüft die Adresse, die nginx auf Port 81 sieht. Geht der Aufruf über einen Proxy-Host oder NAT, ist es dessen Absenderadresse.
- Schlüssel testen: `GET /api/tokens`. `GET /api/` ist die öffentliche Statusabfrage und antwortet jedem.
- Den Cloudflare-Token aus den Einstellungen nutzt ein Schlüssel nur, wenn er dort für alle Benutzer freigegeben ist, auch wenn der Besitzer Admin ist. Sonst gibt es weder automatisches DNS noch die DNS-Prüfung für Zertifikate; vorhandene Records bleiben bestehen. Löscht ein Schlüssel so einen Host, bleiben dessen Records bei Cloudflare stehen (Warnung im Journal).
- "API key #… refused" im Journal nennt Schlüssel und Grund: widerrufen, abgelaufen, falsche Adresse oder Besitzer gesperrt. Die letzte Nutzung wird höchstens einmal je Minute geschrieben.

## Agent Management

Agents are managed via `/wireguard` — open a link card and click "Agent".

**Install on a new host:**
```bash
curl -fsSL -H "X-Reg-Token: TOKEN" "<publicUrl>/api/agent/install?public_url=URL&tunnel_url=URL" | bash
```

**Agent logs on remote hosts:**
```bash
journalctl -u floppyguard-agent -f
systemctl status floppyguard-agent
systemctl restart floppyguard-agent
```

**Agent self-update:**
Agents compare their local `SCRIPT_VERSION` against `script_version` in the config response
on every 30s poll. If the version changed, they automatically download the new script from
`GET /api/agent/loop-script` and `exec` it — zero-downtime, no systemd restart required.

To trigger a self-update on all agents: bump `AGENT_SCRIPT_VERSION` in
`backend/internal/agent.js`, rebuild the frontend and restart the backend.

**List agents via API:**
```bash
TOKEN=$(curl -s -X POST http://127.0.0.1:3300/api/tokens \
  -H 'Content-Type: application/json' \
  -d '{"identity":"admin@example.com","secret":"..."}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')
curl -s http://127.0.0.1:3300/api/agents -H "Authorization: Bearer $TOKEN"
```

## WireGuard Routing Automation

When you click Apply in the WireGuard planner (scope `metadata-with-config-intent`):

1. **Hub sync** — `wg0.conf` AllowedIPs and ip-route PostUp/PostDown are rewritten from metadata;
   changes go live immediately via `wg set` + `ip route add` (no wg0 restart)
2. **Agent sync** — every connected agent's peer AllowedIPs are updated via the config API;
   agents pick up the new AllowedIPs on their next 30s config poll and run `wg syncconf`
3. **Kernel routes on agents** — after `wg syncconf`, the agent's `sync_routes()` function
   adds missing kernel ip routes, removes stale routes no longer in AllowedIPs, and skips
   networks already routed via physical interfaces (prevents overriding local LAN routes)

The apply result panel in the UI shows which peers were updated and which agents were synced.

## SSL Certificate Renewal

Certificates are renewed automatically by the backend's built-in renewal timer (runs daily).

Since 2.4.0 the DNS-challenge credentials (`credentials/credentials-<id>`) exist on disk only while FloppyGuard runs certbot for that certificate (mode 0600, removed afterwards). On startup the backend deletes leftover `credentials-<id>` files, except when a file is the only copy (DNS certificate without credentials in the database; a warning is logged). Consequences:

- The distribution's `certbot.timer` can no longer renew the FloppyGuard `npm-*` DNS certificates. Limit it to certificates FloppyGuard does not manage. On the hub this is done with a `certbot.service` drop-in, for example:
  ```ini
  # /etc/systemd/system/certbot.service.d/override.conf
  [Service]
  ExecStart=
  ExecStart=/usr/bin/certbot -q renew --no-random-sleep-on-renew --cert-name sso-comnic-it-de
  ```
  then `systemctl daemon-reload`.
- To renew a FloppyGuard certificate by hand, use **Renew** in the UI, not `certbot renew` on the shell.

If certbot plugin is missing:
```bash
. /opt/certbot/bin/activate
pip install certbot-dns-cloudflare certbot-dns-multi~=4.9
deactivate
systemctl restart floppyguard-backend
```

## Proxy Host Config Stuck / Not Regenerating

If a proxy host shows "offline" or its nginx config is missing from `/data/nginx/proxy_host/`:

1. Open the proxy host in the UI and save it (triggers regeneration)
2. Or copy from legacy backup:
   ```bash
   cp /opt/npm/data/nginx/proxy_host/<id>.conf /data/nginx/proxy_host/
   nginx -t && nginx -s reload
   ```

## SPA Routes Return 404

All SPA routes (`/gateway`, `/wireguard`, `/platform`) are handled by nginx `try_files → /index.html`.

```bash
grep -A5 "location /" /etc/nginx/conf.d/floppyguard.conf
nginx -t
```

## Database

```bash
mysql -u npm -pnpm npm
mysqlshow -u npm -pnpm npm
```

## Logrotate

```bash
logrotate -f /etc/logrotate.d/nginx-proxy-manager
```

## Troubleshooting: Backend Won't Start

```bash
journalctl -u floppyguard-backend -n 50 --no-pager
```

Common causes:
- **MySQL not running**: `systemctl start mysql`
- **Port 3300 in use**: `ss -tlnp | grep 3300` → `systemctl restart floppyguard-backend`
- **Migration error**: check DB schema, backup DB before retrying

## Legacy NPM

Cutover already executed. To fully remove:
```bash
cd /opt/npm && docker compose down
# Keep /opt/npm/letsencrypt/ — certs still in use via symlinks
```
