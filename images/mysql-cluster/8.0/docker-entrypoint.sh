#!/usr/bin/env bash
set -Eeuo pipefail

log() {
  local level="$1"; shift
  printf '%s [OpenELS-PXC] [%s] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$level" "$*" >&2
}

file_env() {
  local var="$1"
  local fileVar="${var}_FILE"
  local def="${2:-}"
  if [ "${!var:-}" ] && [ "${!fileVar:-}" ]; then
    log ERROR "Both $var and $fileVar are set (mutually exclusive)"
    exit 1
  fi
  local val="$def"
  if [ "${!var:-}" ]; then
    val="${!var}"
  elif [ "${!fileVar:-}" ]; then
    val="$(< "${!fileVar}")"
  fi
  export "$var"="$val"
  unset "$fileVar"
}

if [ "${1:0:1}" = '-' ]; then
  set -- mysqld "$@"
fi

if [ "$1" != 'mysqld' ]; then
  exec "$@"
fi

# Pass through help/version checks directly
for arg in "$@"; do
  case "$arg" in
    -V|--version|-?|--help|--print-defaults|--verbose)
      exec "$@"
      ;;
  esac
done

DATADIR="${MYSQL_DATADIR:-/var/lib/mysql}"
SOCKET="/var/run/mysqld/mysqld.sock"
CLUSTER_CNF="/etc/mysql/mysql.conf.d/50-openels-cluster.cnf"

# Re-exec as mysql (999:999) if started as root
if [ "$(id -u)" = '0' ]; then
  mkdir -p "$DATADIR" /var/run/mysqld /var/log/mysql /etc/mysql/mysql.conf.d /etc/mysql/conf.d
  chown mysql:mysql /var/run/mysqld /var/log/mysql /etc/mysql/mysql.conf.d
  chmod 0755 /etc/mysql /etc/mysql/conf.d
  chmod 0775 /etc/mysql/mysql.conf.d
  chmod 1777 /var/run/mysqld

  if [ -d "$DATADIR" ]; then
    owner_uid="$(stat -c '%u' "$DATADIR" 2>/dev/null || echo 999)"
    if [ -z "$(ls -A "$DATADIR" 2>/dev/null)" ]; then
      chown mysql:mysql "$DATADIR"
    elif [ "$owner_uid" != "999" ]; then
      if [ "${OPENELS_CHOWN_EXISTING_DATADIR:-0}" = "1" ]; then
        log WARN "Recursively chowning populated $DATADIR (uid $owner_uid -> 999) due to OPENELS_CHOWN_EXISTING_DATADIR=1"
        chown -R mysql:mysql "$DATADIR"
      else
        log ERROR "Refusing blind recursive chown on foreign-owned populated $DATADIR (uid=$owner_uid). Set OPENELS_CHOWN_EXISTING_DATADIR=1 to override."
        exit 1
      fi
    fi
  fi
  exec setpriv --reuid=999 --regid=999 --init-groups "$0" "$@"
fi

# Guard against silent irreversible MySQL <= 5.7 upgrade
if [ -d "$DATADIR/mysql" ] && [ ! -f "$DATADIR/mysql.ibd" ]; then
  if [ "${OPENELS_ALLOW_LEGACY_UPGRADE:-0}" != "1" ]; then
    log ERROR "Detected legacy MySQL <= 5.7 data directory in $DATADIR (missing mysql.ibd). Refusing silent irreversible upgrade. Set OPENELS_ALLOW_LEGACY_UPGRADE=1 to override."
    exit 1
  fi
  log WARN "Proceeding with legacy <= 5.7 upgrade due to OPENELS_ALLOW_LEGACY_UPGRADE=1"
fi

CLUSTER_NAME="${CLUSTER_NAME:-openels-cluster}"
CLUSTER_JOIN="${CLUSTER_JOIN:-}"
NODE_ADDR="${WSREP_NODE_ADDRESS:-$(hostname -i 2>/dev/null | awk '{print $1}')}"
NODE_NAME="${WSREP_NODE_NAME:-$(hostname)}"
SST_METHOD="${WSREP_SST_METHOD:-xtrabackup-v2}"
ENCRYPT_TRAFFIC="${PXC_ENCRYPT_CLUSTER_TRAFFIC:-ON}"

TLS_CA="${WSREP_TLS_CA:-}"
TLS_CERT="${WSREP_TLS_CERT:-}"
TLS_KEY="${WSREP_TLS_KEY:-}"
if [ -z "$TLS_CA" ] && [ -f /etc/mysql/ssl/ca.pem ] && [ -f /etc/mysql/ssl/server-cert.pem ] && [ -f /etc/mysql/ssl/server-key.pem ]; then
  TLS_CA="/etc/mysql/ssl/ca.pem"
  TLS_CERT="/etc/mysql/ssl/server-cert.pem"
  TLS_KEY="/etc/mysql/ssl/server-key.pem"
fi

# Generate cluster topology config (loaded before user /etc/mysql/conf.d/)
if [ -w "$(dirname "$CLUSTER_CNF")" ] || [ -w "$CLUSTER_CNF" ]; then
  {
    echo "[mysqld]"
    echo "wsrep_cluster_name = ${CLUSTER_NAME}"
    echo "wsrep_cluster_address = gcomm://${CLUSTER_JOIN}"
    [ -n "$NODE_ADDR" ] && echo "wsrep_node_address = ${NODE_ADDR}"
    [ -n "$NODE_NAME" ] && echo "wsrep_node_name = ${NODE_NAME}"
    echo "wsrep_sst_method = ${SST_METHOD}"
    echo "pxc_encrypt_cluster_traffic = ${ENCRYPT_TRAFFIC}"
    if [ -n "$TLS_CA" ] && [ -n "$TLS_CERT" ] && [ -n "$TLS_KEY" ]; then
      echo "ssl-ca = ${TLS_CA}"
      echo "ssl-cert = ${TLS_CERT}"
      echo "ssl-key = ${TLS_KEY}"
      if [ "${ENCRYPT_TRAFFIC^^}" = "ON" ] || [ "${ENCRYPT_TRAFFIC}" = "1" ]; then
        echo "wsrep_provider_options = \"socket.ssl_ca=${TLS_CA};socket.ssl_cert=${TLS_CERT};socket.ssl_key=${TLS_KEY}\""
      fi
    fi
    if [ -n "$TLS_CA" ] && [ -n "$TLS_CERT" ] && [ -n "$TLS_KEY" ] && { [ "${ENCRYPT_TRAFFIC^^}" = "ON" ] || [ "${ENCRYPT_TRAFFIC}" = "1" ]; }; then
      echo ""
      echo "[sst]"
      echo "encrypt = 4"
      echo "ssl-ca = ${TLS_CA}"
      echo "ssl-cert = ${TLS_CERT}"
      echo "ssl-key = ${TLS_KEY}"
    fi
  } > "$CLUSTER_CNF"
  chmod 0644 "$CLUSTER_CNF"
fi

# Bootstrap initialization ONLY when datadir is empty AND CLUSTER_JOIN is empty
if [ ! -f "$DATADIR/mysql.ibd" ] && [ -z "$CLUSTER_JOIN" ]; then
  file_env 'MYSQL_ROOT_PASSWORD'
  file_env 'MYSQL_ALLOW_EMPTY_PASSWORD'
  file_env 'MYSQL_RANDOM_ROOT_PASSWORD'
  file_env 'MYSQL_ROOT_HOST' '%'
  file_env 'MYSQL_DATABASE'
  file_env 'MYSQL_USER'
  file_env 'MYSQL_PASSWORD'

  if [ -z "$MYSQL_ROOT_PASSWORD" ] && [ -z "$MYSQL_ALLOW_EMPTY_PASSWORD" ] && [ -z "$MYSQL_RANDOM_ROOT_PASSWORD" ]; then
    log ERROR "Bootstrap requires MYSQL_ROOT_PASSWORD(_FILE), MYSQL_ALLOW_EMPTY_PASSWORD, or MYSQL_RANDOM_ROOT_PASSWORD"
    exit 1
  fi

  if [ -n "$MYSQL_RANDOM_ROOT_PASSWORD" ]; then
    MYSQL_ROOT_PASSWORD="$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 24)"
    log INFO "GENERATED ROOT PASSWORD: ${MYSQL_ROOT_PASSWORD}"
  fi

  log INFO "Initializing bootstrap PXC 8.0 datadir in $DATADIR"
  mysqld --initialize-insecure --datadir="$DATADIR" --wsrep-provider=none --wsrep_on=OFF

  log INFO "Starting temporary local mysqld for initial SQL setup"
  mysqld --datadir="$DATADIR" --skip-networking --socket="$SOCKET" --wsrep-provider=none --wsrep_on=OFF --pid-file=/var/run/mysqld/init.pid &
  init_pid=$!

  for _ in $(seq 1 60); do
    if mysqladmin --protocol=socket --socket="$SOCKET" -uroot ping >/dev/null 2>&1; then
      break
    fi
    if ! kill -0 "$init_pid" 2>/dev/null; then
      log ERROR "Temporary mysqld exited unexpectedly during initialization"
      exit 1
    fi
    sleep 1
  done

  if ! mysqladmin --protocol=socket --socket="$SOCKET" -uroot ping >/dev/null 2>&1; then
    log ERROR "Timed out waiting for temporary mysqld"
    exit 1
  fi

  sql_escape() { printf '%s' "$1" | sed "s/'/''/g"; }
  esc_root_pw="$(sql_escape "$MYSQL_ROOT_PASSWORD")"
  esc_root_host="$(sql_escape "$MYSQL_ROOT_HOST")"

  mysql --protocol=socket --socket="$SOCKET" -uroot <<-EOSQL
    SET @@SESSION.SQL_LOG_BIN=0;
    ALTER USER 'root'@'localhost' IDENTIFIED BY '${esc_root_pw}';
    FLUSH PRIVILEGES;
EOSQL

  mysql_cmd=(mysql --protocol=socket --socket="$SOCKET" -uroot)
  if [ -n "$MYSQL_ROOT_PASSWORD" ]; then
    export MYSQL_PWD="$MYSQL_ROOT_PASSWORD"
  fi

  if [ -n "$MYSQL_ROOT_HOST" ] && [ "$MYSQL_ROOT_HOST" != 'localhost' ]; then
    "${mysql_cmd[@]}" <<-EOSQL
      SET @@SESSION.SQL_LOG_BIN=0;
      CREATE USER IF NOT EXISTS 'root'@'${esc_root_host}' IDENTIFIED BY '${esc_root_pw}';
      GRANT ALL ON *.* TO 'root'@'${esc_root_host}' WITH GRANT OPTION;
      FLUSH PRIVILEGES;
EOSQL
  fi

  if [ -n "$MYSQL_DATABASE" ]; then
    "${mysql_cmd[@]}" -e "CREATE DATABASE IF NOT EXISTS \`${MYSQL_DATABASE}\`;"
    mysql_cmd+=("$MYSQL_DATABASE")
  fi

  if [ -n "$MYSQL_USER" ] && [ -n "$MYSQL_PASSWORD" ]; then
    esc_user="$(sql_escape "$MYSQL_USER")"
    esc_pw="$(sql_escape "$MYSQL_PASSWORD")"
    "${mysql_cmd[@]}" <<-EOSQL
      CREATE USER IF NOT EXISTS '${esc_user}'@'%' IDENTIFIED BY '${esc_pw}';
EOSQL
    if [ -n "$MYSQL_DATABASE" ]; then
      "${mysql_cmd[@]}" -e "GRANT ALL ON \`${MYSQL_DATABASE}\`.* TO '${esc_user}'@'%';"
    fi
  fi

  if [ -d /docker-entrypoint-initdb.d ]; then
    for f in /docker-entrypoint-initdb.d/*; do
      [ -e "$f" ] || continue
      case "$f" in
        *.sh)
          log INFO "Running init script $f"
          # shellcheck source=/dev/null
          if [ -x "$f" ]; then "$f"; else . "$f"; fi
          ;;
        *.sql)     log INFO "Running $f"; "${mysql_cmd[@]}" < "$f" ;;
        *.sql.gz)  log INFO "Running $f"; gunzip -c "$f" | "${mysql_cmd[@]}" ;;
        *.sql.bz2) log INFO "Running $f"; bunzip2 -c "$f" | "${mysql_cmd[@]}" ;;
        *.sql.xz)  log INFO "Running $f"; xzcat "$f" | "${mysql_cmd[@]}" ;;
        *.sql.zst) log INFO "Running $f"; zstd -dc "$f" | "${mysql_cmd[@]}" ;;
      esac
    done
  fi

  log INFO "Shutting down temporary mysqld"
  mysqladmin --protocol=socket --socket="$SOCKET" -uroot shutdown
  unset MYSQL_PWD
  wait "$init_pid" || true
  log INFO "Bootstrap initialization complete"
fi

# Automatic WSREP position recovery on restart after unclean shutdown
extra_args=()
if [ -f "$DATADIR/mysql.ibd" ] && [ -f "$DATADIR/grastate.dat" ]; then
  if grep -Eq '^seqno:\s*-1$' "$DATADIR/grastate.dat"; then
    log INFO "Detected seqno=-1 in grastate.dat; running mysqld --wsrep-recover"
    rec_log="$(mktemp /tmp/wsrep-recover.XXXXXX)"
    "$@" --wsrep-recover --log-error-verbosity=3 --log-error="$rec_log" || true
    start_pos="$(grep 'Recovered position:' "$rec_log" | tail -n1 | sed -E 's/.*Recovered position:\s*([^[:space:]]+).*/\1/' || true)"
    rm -f "$rec_log"
    if [ -n "$start_pos" ]; then
      log INFO "Recovered WSREP position: $start_pos"
      extra_args+=("--wsrep_start_position=${start_pos}")
    fi
  fi
fi

log INFO "Starting MySQL 8.0 cluster compat node (cluster=${CLUSTER_NAME}, join=${CLUSTER_JOIN:-<bootstrap>}, addr=${NODE_ADDR:-auto}, tls=${ENCRYPT_TRAFFIC})"
exec "$@" "${extra_args[@]}"
