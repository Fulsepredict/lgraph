#!/usr/bin/env bash
# prod-fortress-auditor v2.1.0 — 100% read-only снимок конфигурации Linux VPS.
# Инвариант безопасности: НИКОГДА не читает .env, приватные ключи, сырые строки crontab
# или переменные окружения и аргументы запуска контейнеров из docker inspect.
export LC_ALL=C LANG=C
set -uo pipefail

COLLECTED_AT_UTC="$(date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo "1970-01-01T00:00:00Z")"
RUNNING_AS_ROOT="false"
[ "$(id -u 2>/dev/null || echo 1)" = "0" ] && RUNNING_AS_ROOT="true"

is_perm_denied() {
  case "$1" in *"Permission denied"*|*"permission denied"*|*"Operation not permitted"*|*"you need to be root"*|*"must be root"*) return 0 ;; *) return 1 ;; esac
}

# 1. Публичные порты (TCP LISTEN вне loopback)
PORTS_STATUS="ok"; PUBLIC_PORTS_CSV=""; SENSITIVE_PORTS_CSV=""; UNEXPECTED_PORTS_CSV=""
if command -v ss >/dev/null 2>&1; then RAW_LISTEN="$(ss -tlnH 2>&1)"; SS_RC=$?
elif command -v netstat >/dev/null 2>&1; then RAW_LISTEN="$(netstat -tln 2>&1 | awk 'NR>2 {print $4}')"; SS_RC=$?
else PORTS_STATUS="tool_missing"; RAW_LISTEN=""; SS_RC=127; fi
if [ "$PORTS_STATUS" = "ok" ]; then
  if [ "$SS_RC" -ne 0 ] && is_perm_denied "$RAW_LISTEN"; then PORTS_STATUS="permission_denied"
  else
    PUBLIC_PORTS_CSV="$(printf '%s\n' "$RAW_LISTEN" | awk '{
        addr = ($4 != "" && $1 ~ /^(LISTEN|tcp)/) ? $4 : $1
        if (addr ~ /^127\./ || addr ~ /^\[?::1\]?:/ || addr ~ /^\[?::ffff:127\./i || addr ~ /^localhost:/ || addr ~ /^\[?fe80:/i) next
        n = split(addr, parts, ":"); port = parts[n]
        if (port ~ /^[0-9]+$/) seen[port + 0] = 1
      } END { for (p in seen) print p }' | sort -n | paste -sd, -)"
    for p in $(printf '%s' "$PUBLIC_PORTS_CSV" | tr ',' ' '); do
      case "$p" in 2375|2376|3306|5432|5672|6379|9000|9090|9200|11211|15672|27017) SENSITIVE_PORTS_CSV="${SENSITIVE_PORTS_CSV:+$SENSITIVE_PORTS_CSV,}$p" ;; esac
      case "$p" in 22|80|443) ;; *) UNEXPECTED_PORTS_CSV="${UNEXPECTED_PORTS_CSV:+$UNEXPECTED_PORTS_CSV,}$p" ;; esac
    done
  fi
fi

# 2. Межсетевой экран (ufw / firewalld / nftables / iptables)
FW_STATUS="tool_missing"; FW_ACTIVE="false"; FW_BACKEND="none"
if command -v ufw >/dev/null 2>&1; then
  FW_OUT="$(ufw status 2>&1)"; FW_RC=$?; FW_BACKEND="ufw"
  if [ "$FW_RC" -ne 0 ] && is_perm_denied "$FW_OUT"; then FW_STATUS="permission_denied"
  else FW_STATUS="ok"; printf '%s' "$FW_OUT" | grep -q "^Status: active" && FW_ACTIVE="true"; fi
fi
if [ "$FW_ACTIVE" = "false" ] && [ "$FW_STATUS" != "permission_denied" ] && command -v firewall-cmd >/dev/null 2>&1; then
  FW_OUT="$(firewall-cmd --state 2>&1)"; FW_RC=$?
  if [ "$FW_RC" -ne 0 ] && is_perm_denied "$FW_OUT"; then FW_STATUS="permission_denied"; FW_BACKEND="firewalld"
  elif printf '%s' "$FW_OUT" | grep -q "^running"; then FW_STATUS="ok"; FW_ACTIVE="true"; FW_BACKEND="firewalld"
  elif [ "$FW_STATUS" = "tool_missing" ]; then FW_STATUS="ok"; FW_BACKEND="firewalld"; fi
fi
if [ "$FW_ACTIVE" = "false" ] && [ "$FW_STATUS" != "permission_denied" ] && command -v nft >/dev/null 2>&1; then
  FW_OUT="$(nft list ruleset 2>&1)"; FW_RC=$?
  if [ "$FW_RC" -ne 0 ] && is_perm_denied "$FW_OUT"; then [ "$FW_STATUS" = "tool_missing" ] && { FW_STATUS="permission_denied"; FW_BACKEND="nftables"; }
  elif printf '%s' "$FW_OUT" | grep -Eq "policy drop| drop| reject"; then FW_STATUS="ok"; FW_ACTIVE="true"; FW_BACKEND="nftables"
  elif [ "$FW_STATUS" = "tool_missing" ]; then FW_STATUS="ok"; FW_BACKEND="nftables"; fi
fi
if [ "$FW_ACTIVE" = "false" ] && [ "$FW_STATUS" != "permission_denied" ] && command -v iptables >/dev/null 2>&1; then
  FW_OUT="$(iptables -S INPUT 2>&1)"; FW_RC=$?
  if [ "$FW_RC" -ne 0 ] && is_perm_denied "$FW_OUT"; then [ "$FW_STATUS" = "tool_missing" ] && { FW_STATUS="permission_denied"; FW_BACKEND="iptables"; }
  elif printf '%s' "$FW_OUT" | grep -Eq "^-P INPUT (DROP|REJECT)|-j (DROP|REJECT)"; then FW_STATUS="ok"; FW_ACTIVE="true"; FW_BACKEND="iptables"
  elif [ "$FW_STATUS" = "tool_missing" ]; then FW_STATUS="ok"; FW_BACKEND="iptables"; fi
fi

# 3. Харденинг SSH (без чтения ключей)
SSH_STATUS="tool_missing"; SSH_ROOT_LOGIN="unknown"; SSH_PASS_AUTH="unknown"
SSHD_BIN="$(command -v sshd 2>/dev/null || true)"
[ -z "$SSHD_BIN" ] && [ -x /usr/sbin/sshd ] && SSHD_BIN="/usr/sbin/sshd"
if [ -n "$SSHD_BIN" ]; then
  SSH_OUT="$("$SSHD_BIN" -T 2>&1)"; SSH_RC=$?
  if [ "$SSH_RC" -eq 0 ]; then
    SSH_STATUS="ok"
    SSH_ROOT_LOGIN="$(printf '%s\n' "$SSH_OUT" | awk '$1=="permitrootlogin"{print tolower($2); exit}')"
    SSH_PASS_AUTH="$(printf '%s\n' "$SSH_OUT" | awk '$1=="passwordauthentication"{print tolower($2); exit}')"
  elif is_perm_denied "$SSH_OUT"; then SSH_STATUS="permission_denied"; fi
fi
if [ "$SSH_STATUS" != "ok" ] && [ -e /etc/ssh/sshd_config ]; then
  if [ -r /etc/ssh/sshd_config ]; then
    SSH_STATUS="ok"; SSH_FILES=()
    for sf in /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config; do [ -f "$sf" ] && [ -r "$sf" ] && SSH_FILES+=("$sf"); done
    SSH_CFG=""; [ "${#SSH_FILES[@]}" -gt 0 ] && SSH_CFG="$(awk '{sub(/#.*/, ""); print}' "${SSH_FILES[@]}" 2>/dev/null || true)"
    SSH_ROOT_LOGIN="$(printf '%s\n' "$SSH_CFG" | awk 'tolower($1)=="permitrootlogin"{v=tolower($2); exit} END{print (v?v:"prohibit-password")}')"
    SSH_PASS_AUTH="$(printf '%s\n' "$SSH_CFG" | awk 'tolower($1)=="passwordauthentication"{v=tolower($2); exit} END{print (v?v:"yes")}')"
  else SSH_STATUS="permission_denied"; fi
fi

# 4. Публичные TLS-сертификаты (строго X.509 публичные сертификаты, исключая *key* и *priv*)
TLS_STATUS="ok"; TLS_CERTS_FOUND=0; TLS_MIN_DAYS=0
if ! command -v openssl >/dev/null 2>&1; then
  TLS_STATUS="tool_missing"
elif [ -d /etc/letsencrypt/live ] && [ ! -r /etc/letsencrypt/live ]; then
  TLS_STATUS="permission_denied"
else
  NOW_EPOCH="$(date -u +%s 2>/dev/null || echo 0)"; MIN_DAYS_INIT=""
  for cpath in /etc/letsencrypt/live/*/fullchain.pem /etc/letsencrypt/live/*/cert.pem /etc/nginx/ssl/*.crt /etc/nginx/ssl/*.pem; do
    [ -f "$cpath" ] || continue
    case "$cpath" in *key*|*priv*) continue ;; esac
    [ -r "$cpath" ] || { [ "$TLS_CERTS_FOUND" -eq 0 ] && TLS_STATUS="permission_denied"; continue; }
    END_RAW="$(openssl x509 -enddate -noout -in "$cpath" 2>/dev/null | sed 's/^notAfter=//')"
    [ -n "$END_RAW" ] || continue
    END_EPOCH="$(date -u -d "$END_RAW" +%s 2>/dev/null || echo "")"
    [ -n "$END_EPOCH" ] || continue
    DAYS=$(( (END_EPOCH - NOW_EPOCH) / 86400 ))
    TLS_CERTS_FOUND=$(( TLS_CERTS_FOUND + 1 )); TLS_STATUS="ok"
    if [ -z "$MIN_DAYS_INIT" ] || [ "$DAYS" -lt "$MIN_DAYS_INIT" ]; then MIN_DAYS_INIT="$DAYS"; fi
  done
  [ -n "$MIN_DAYS_INIT" ] && TLS_MIN_DAYS="$MIN_DAYS_INIT"
fi

# 5. Reverse proxy (Nginx / Caddy с очисткой комментариев # и защитой от подмены $http_x_forwarded_for)
PROXY_STATUS="tool_missing"; PROXY_HTTPS="false"; PROXY_FWD="false"
if [ -d /etc/nginx ]; then
  if [ ! -r /etc/nginx/nginx.conf ]; then PROXY_STATUS="permission_denied"
  else
    PROXY_STATUS="ok"; NGX_FILES=()
    for nf in /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/*; do [ -f "$nf" ] && [ -r "$nf" ] && NGX_FILES+=("$nf"); done
    NGX_TXT=""; [ "${#NGX_FILES[@]}" -gt 0 ] && NGX_TXT="$(awk '{sub(/#.*/, ""); print}' "${NGX_FILES[@]}" 2>/dev/null || true)"
    printf '%s\n' "$NGX_TXT" | grep -Eq '(^|[[:space:];{])include[[:space:]]+[^;]*proxy_params([[:space:];]|$)' && [ -r /etc/nginx/proxy_params ] && NGX_TXT="$NGX_TXT"$'\n'"$(awk '{sub(/#.*/, ""); print}' /etc/nginx/proxy_params 2>/dev/null || true)"
    printf '%s\n' "$NGX_TXT" | grep -Eq 'listen[[:space:]][^;]*(443|ssl)|ssl_certificate[[:space:]]' && PROXY_HTTPS="true"
    printf '%s\n' "$NGX_TXT" | grep -Eiq 'proxy_set_header[[:space:]]+(X-Forwarded-For|X-Real-IP)[[:space:]]+["'\'']?(\$remote_addr|\$proxy_add_x_forwarded_for)' && ! printf '%s\n' "$NGX_TXT" | grep -Eiq 'proxy_set_header[[:space:]]+(X-Forwarded-For|X-Real-IP)[[:space:]]+[^;]*\$http_x_(forwarded_for|real_ip)' && PROXY_FWD="true"
  fi
elif [ -e /etc/caddy/Caddyfile ]; then
  if [ ! -r /etc/caddy/Caddyfile ]; then PROXY_STATUS="permission_denied"
  else
    PROXY_STATUS="ok"; CADDY_EVAL="$(awk '{sub(/#.*/, ""); gsub(/^[ \t]+|[ \t]+$/, ""); if ($0=="") next}
      d==0 && $0~/^\{/ { g=1 }; d==0 && $0!~/^\{/ { h=$0; sub(/\{.*/, "", h); gsub(/,/, " ", h); n=split(h, a, /[ \t]+/); if ($0~/\{/ || !u) { if ($0!~/\{/) u=1; for (i=1;i<=n;i++) if (a[i]!="" && a[i]!~/^\(/) if (a[i]!~/^http:\/\// && a[i]!~/(^|:)80$/) hs++ } }
      g && $0~/(^|[ \t{])auto_https[ \t]+off([ \t};]|$)/ { ao=1 }; !g && $1=="tls" && $2!="off" { et=1 }; !g && $1=="reverse_proxy" { rp=1 }
      { o=gsub(/\{/, "{"); c=gsub(/\}/, "}"); d+=o-c; if (d<=0) { d=0; g=0 } } END { printf "%s|%s", (hs>0 && (!ao || et) ? "true" : "false"), (rp ? "true" : "false") }' /etc/caddy/Caddyfile 2>/dev/null || echo "false|false")"
    PROXY_HTTPS="${CADDY_EVAL%%|*}"; PROXY_FWD="${CADDY_EVAL##*|}"
  fi
fi

# 6. Docker (строгий --format: только User, лимиты, Healthcheck, LogConfig и Mounts)
DOCKER_STATUS="tool_missing"; DOCKER_COUNT=0; DOCKER_NON_ROOT="true"; DOCKER_LIMITS="true"
DOCKER_SOCK="false"; DOCKER_HC="true"; DOCKER_LOG_ROT="true"
if command -v docker >/dev/null 2>&1; then
  DPS_OUT="$(docker ps -q 2>&1)"; DPS_RC=$?
  if [ "$DPS_RC" -ne 0 ]; then
    if is_perm_denied "$DPS_OUT"; then DOCKER_STATUS="permission_denied"; else DOCKER_STATUS="tool_missing"; fi
  else
    DOCKER_STATUS="ok"; DAEMON_LOG_OK="false"
    [ -r /etc/docker/daemon.json ] && grep -q '"max-size"' /etc/docker/daemon.json 2>/dev/null && DAEMON_LOG_OK="true"
    for cid in $DPS_OUT; do
      DOCKER_COUNT=$(( DOCKER_COUNT + 1 ))
      META="$(docker inspect --format '{{.Config.User}}|{{.HostConfig.Memory}}|{{.HostConfig.NanoCpus}}|{{.HostConfig.CpuQuota}}|{{if .Config.Healthcheck}}1{{else}}0{{end}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}|{{.HostConfig.LogConfig.Type}}|{{index .HostConfig.LogConfig.Config "max-size"}}|{{range .Mounts}}{{if or (eq .Source "/var/run/docker.sock") (eq .Source "/run/docker.sock")}}SOCK{{end}}{{end}}' "$cid" 2>/dev/null || true)"
      IFS='|' read -r C_USER C_MEM C_NCPU C_QUOTA C_HC C_HSTATE C_LTYPE C_LMAX C_SOCK <<< "$META"
      case "$C_USER" in ""|"0"|"root"|"0:"*|"root:"*) DOCKER_NON_ROOT="false" ;; esac
      if [ "${C_MEM:-0}" = "0" ] && [ "${C_NCPU:-0}" = "0" ] && [ "${C_QUOTA:-0}" = "0" ]; then DOCKER_LIMITS="false"; fi
      if [ "$C_HC" != "1" ] || { [ "${C_HSTATE:-none}" != "none" ] && [ "$C_HSTATE" != "healthy" ]; }; then DOCKER_HC="false"; fi
      case "$C_SOCK" in *SOCK*) DOCKER_SOCK="true" ;; esac
      if [ "$DAEMON_LOG_OK" != "true" ] && [ -z "${C_LMAX:-}" ] && [ "${C_LTYPE:-json-file}" = "json-file" ]; then DOCKER_LOG_ROT="false"; fi
    done
  fi
fi

# 7. Расписание бэкапов (ТОЛЬКО безопасные имена таймеров/файлов, 0 строк команд!)
BKP_STATUS="ok"; BKP_SCHED="false"; BKP_LIST_CSV=""
if command -v systemctl >/dev/null 2>&1; then
  for tmr in $(systemctl list-timers --all --no-legend 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i ~ /\.timer$/) print $i}' | grep -Ei 'backup|dump|restic|borg|wal|rclone' || true); do
    BKP_LIST_CSV="${BKP_LIST_CSV:+$BKP_LIST_CSV,}systemd:$tmr"
  done
fi
for cdir in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly; do
  [ -d "$cdir" ] || continue
  for cf in "$cdir"/*; do
    [ -f "$cf" ] || continue
    bname="$(basename "$cf")"
    printf '%s' "$bname" | grep -Eiq 'backup|dump|restic|borg|pg|db' && BKP_LIST_CSV="${BKP_LIST_CSV:+$BKP_LIST_CSV,}cron:$bname"
  done
done
if command -v crontab >/dev/null 2>&1; then
  CRON_OUT="$(crontab -l 2>&1)"; CRON_RC=$?
  if [ "$CRON_RC" -eq 0 ] && printf '%s\n' "$CRON_OUT" | grep -v '^[[:space:]]*#' | grep -Eiq 'backup|pg_dump|mysqldump|sqlite3|restic|borg'; then
    BKP_LIST_CSV="${BKP_LIST_CSV:+$BKP_LIST_CSV,}crontab:backup_job_present"
  elif [ "$CRON_RC" -ne 0 ] && is_perm_denied "$CRON_OUT" && [ -z "$BKP_LIST_CSV" ]; then BKP_STATUS="permission_denied"; fi
fi
[ -n "$BKP_LIST_CSV" ] && BKP_SCHED="true"

# 8. Ротация логов, 9. Ресурсы, 10. NTP
LOGS_STATUS="ok"; LOGS_ROT="false"
if [ -f /etc/logrotate.conf ] || [ -d /etc/logrotate.d ]; then LOGS_ROT="true"
elif [ -r /etc/systemd/journald.conf ] && grep -Eq '^[[:space:]]*SystemMaxUse=' /etc/systemd/journald.conf 2>/dev/null; then LOGS_ROT="true"; fi

RES_STATUS="ok"
DISK_PCT="$(df -P / 2>/dev/null | awk 'NR==2 {gsub(/%/,"",$5); print $5+0}')"
INODE_PCT="$(df -Pi / 2>/dev/null | awk 'NR==2 {gsub(/%/,"",$5); print $5+0}')"
MEM_AVAIL_MB="$(awk '/^MemAvailable:/ {printf "%d", $2/1024; exit}' /proc/meminfo 2>/dev/null)"
[ -z "$MEM_AVAIL_MB" ] && command -v free >/dev/null 2>&1 && MEM_AVAIL_MB="$(free -m 2>/dev/null | awk '/^Mem:/ {print $7+0; exit}')"
{ [ -z "$DISK_PCT" ] || [ -z "$MEM_AVAIL_MB" ]; } && RES_STATUS="tool_missing"
: "${DISK_PCT:=0}" "${INODE_PCT:=0}" "${MEM_AVAIL_MB:=0}"

NTP_STATUS="tool_missing"; NTP_SYNC="false"
if command -v timedatectl >/dev/null 2>&1; then
  NTP_VAL="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)"
  [ "$NTP_VAL" = "yes" ] && { NTP_STATUS="ok"; NTP_SYNC="true"; }
  [ "$NTP_VAL" = "no" ] && { NTP_STATUS="ok"; NTP_SYNC="false"; }
fi
if [ "$NTP_STATUS" = "tool_missing" ] && command -v chronyc >/dev/null 2>&1; then
  CHR_OUT="$(chronyc tracking 2>&1)"; CHR_RC=$?
  if [ "$CHR_RC" -eq 0 ]; then NTP_STATUS="ok"; printf '%s' "$CHR_OUT" | grep -q "Leap status.*Normal" && NTP_SYNC="true"
  elif is_perm_denied "$CHR_OUT"; then NTP_STATUS="permission_denied"; fi
fi

export COLLECTED_AT_UTC RUNNING_AS_ROOT PORTS_STATUS PUBLIC_PORTS_CSV SENSITIVE_PORTS_CSV UNEXPECTED_PORTS_CSV
export FW_STATUS FW_ACTIVE FW_BACKEND SSH_STATUS SSH_ROOT_LOGIN SSH_PASS_AUTH TLS_STATUS TLS_CERTS_FOUND TLS_MIN_DAYS
export PROXY_STATUS PROXY_HTTPS PROXY_FWD DOCKER_STATUS DOCKER_COUNT DOCKER_NON_ROOT DOCKER_LIMITS DOCKER_SOCK DOCKER_HC DOCKER_LOG_ROT
export BKP_STATUS BKP_SCHED BKP_LIST_CSV LOGS_STATUS LOGS_ROT RES_STATUS DISK_PCT INODE_PCT MEM_AVAIL_MB NTP_STATUS NTP_SYNC

if command -v python3 >/dev/null 2>&1 && python3 -c "import json" >/dev/null 2>&1; then
  python3 -c '
import json, os
e = os.environ
b = lambda k: e.get(k) == "true"
ints = lambda k: [int(x) for x in e.get(k, "").split(",") if x.strip().isdigit()]
strs = lambda k: [x for x in e.get(k, "").split(",") if x.strip()]
print(json.dumps({
  "schema_version": "2.0.0", "collected_at_utc": e["COLLECTED_AT_UTC"], "running_as_root": b("RUNNING_AS_ROOT"),
  "sections": {
    "ports": {"collection_status": e["PORTS_STATUS"], "public_ports": ints("PUBLIC_PORTS_CSV"), "public_sensitive_ports": ints("SENSITIVE_PORTS_CSV"), "unexpected_public_ports": ints("UNEXPECTED_PORTS_CSV")},
    "firewall": {"collection_status": e["FW_STATUS"], "active": b("FW_ACTIVE"), "backend": e["FW_BACKEND"]},
    "ssh": {"collection_status": e["SSH_STATUS"], "permit_root_login": e["SSH_ROOT_LOGIN"], "password_authentication": e["SSH_PASS_AUTH"]},
    "tls": {"collection_status": e["TLS_STATUS"], "certs_found": int(e["TLS_CERTS_FOUND"]), "min_days_remaining": int(e["TLS_MIN_DAYS"])},
    "nginx_or_proxy": {"collection_status": e["PROXY_STATUS"], "https_configured": b("PROXY_HTTPS"), "safe_forwarded_headers": b("PROXY_FWD")},
    "docker": {"collection_status": e["DOCKER_STATUS"], "containers_count": int(e["DOCKER_COUNT"]), "non_root_all": b("DOCKER_NON_ROOT"), "limits_configured_all": b("DOCKER_LIMITS"), "docker_sock_mounted": b("DOCKER_SOCK"), "healthcheck_ok": b("DOCKER_HC"), "log_rotation_ok": b("DOCKER_LOG_ROT")},
    "backups": {"collection_status": e["BKP_STATUS"], "scheduled": b("BKP_SCHED"), "schedules_found": strs("BKP_LIST_CSV")},
    "logs": {"collection_status": e["LOGS_STATUS"], "rotation_configured": b("LOGS_ROT")},
    "resources": {"collection_status": e["RES_STATUS"], "disk_used_pct": int(e["DISK_PCT"]), "inode_used_pct": int(e["INODE_PCT"]), "mem_available_mb": int(e["MEM_AVAIL_MB"])},
    "ntp": {"collection_status": e["NTP_STATUS"], "synchronized": b("NTP_SYNC")},
  }
}, indent=2))'
else
  awk '
  function jesc(s,    r, k, c) {
    r = ""; for (k = 1; k <= length(s); k++) { c = substr(s, k, 1); if (c == "\\") r = r "\\\\"; else if (c == "\"") r = r "\\\""; else if (c !~ /[\r\n\t]/) r = r c }
    return r
  }
  BEGIN {
    n_p = split(ENVIRON["PUBLIC_PORTS_CSV"], pp, ","); p1 = ""; for (i=1;i<=n_p;i++) if (pp[i]~/^[0-9]+$/) p1 = (p1?p1", ":"") pp[i]
    n_s = split(ENVIRON["SENSITIVE_PORTS_CSV"], sp, ","); p2 = ""; for (i=1;i<=n_s;i++) if (sp[i]~/^[0-9]+$/) p2 = (p2?p2", ":"") sp[i]
    n_u = split(ENVIRON["UNEXPECTED_PORTS_CSV"], up, ","); p3 = ""; for (i=1;i<=n_u;i++) if (up[i]~/^[0-9]+$/) p3 = (p3?p3", ":"") up[i]
    n_b = split(ENVIRON["BKP_LIST_CSV"], bp, ","); b1 = ""; for (i=1;i<=n_b;i++) if (bp[i]!="") b1 = (b1?b1", ":"") "\"" jesc(bp[i]) "\""
    printf "{\n  \"schema_version\": \"2.0.0\",\n  \"collected_at_utc\": \"%s\",\n  \"running_as_root\": %s,\n  \"sections\": {\n", jesc(ENVIRON["COLLECTED_AT_UTC"]), ENVIRON["RUNNING_AS_ROOT"]
    printf "    \"ports\": {\"collection_status\": \"%s\", \"public_ports\": [%s], \"public_sensitive_ports\": [%s], \"unexpected_public_ports\": [%s]},\n", jesc(ENVIRON["PORTS_STATUS"]), p1, p2, p3
    printf "    \"firewall\": {\"collection_status\": \"%s\", \"active\": %s, \"backend\": \"%s\"},\n", jesc(ENVIRON["FW_STATUS"]), ENVIRON["FW_ACTIVE"], jesc(ENVIRON["FW_BACKEND"])
    printf "    \"ssh\": {\"collection_status\": \"%s\", \"permit_root_login\": \"%s\", \"password_authentication\": \"%s\"},\n", jesc(ENVIRON["SSH_STATUS"]), jesc(ENVIRON["SSH_ROOT_LOGIN"]), jesc(ENVIRON["SSH_PASS_AUTH"])
    printf "    \"tls\": {\"collection_status\": \"%s\", \"certs_found\": %d, \"min_days_remaining\": %d},\n", jesc(ENVIRON["TLS_STATUS"]), ENVIRON["TLS_CERTS_FOUND"]+0, ENVIRON["TLS_MIN_DAYS"]+0
    printf "    \"nginx_or_proxy\": {\"collection_status\": \"%s\", \"https_configured\": %s, \"safe_forwarded_headers\": %s},\n", jesc(ENVIRON["PROXY_STATUS"]), ENVIRON["PROXY_HTTPS"], ENVIRON["PROXY_FWD"]
    printf "    \"docker\": {\"collection_status\": \"%s\", \"containers_count\": %d, \"non_root_all\": %s, \"limits_configured_all\": %s, \"docker_sock_mounted\": %s, \"healthcheck_ok\": %s, \"log_rotation_ok\": %s},\n", jesc(ENVIRON["DOCKER_STATUS"]), ENVIRON["DOCKER_COUNT"]+0, ENVIRON["DOCKER_NON_ROOT"], ENVIRON["DOCKER_LIMITS"], ENVIRON["DOCKER_SOCK"], ENVIRON["DOCKER_HC"], ENVIRON["DOCKER_LOG_ROT"]
    printf "    \"backups\": {\"collection_status\": \"%s\", \"scheduled\": %s, \"schedules_found\": [%s]},\n", jesc(ENVIRON["BKP_STATUS"]), ENVIRON["BKP_SCHED"], b1
    printf "    \"logs\": {\"collection_status\": \"%s\", \"rotation_configured\": %s},\n", jesc(ENVIRON["LOGS_STATUS"]), ENVIRON["LOGS_ROT"]
    printf "    \"resources\": {\"collection_status\": \"%s\", \"disk_used_pct\": %d, \"inode_used_pct\": %d, \"mem_available_mb\": %d},\n", jesc(ENVIRON["RES_STATUS"]), ENVIRON["DISK_PCT"]+0, ENVIRON["INODE_PCT"]+0, ENVIRON["MEM_AVAIL_MB"]+0
    printf "    \"ntp\": {\"collection_status\": \"%s\", \"synchronized\": %s}\n  }\n}\n", jesc(ENVIRON["NTP_STATUS"]), ENVIRON["NTP_SYNC"]
  }'
fi
