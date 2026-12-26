#!/bin/sh
set -eu

: "${KEAIDANG_DB_PATH:=/data/keaidang.db}"
: "${KEAIDANG_DB_DRIVER:=sqlite}"
: "${KEAIDANG_DB_HOST:=}"
: "${KEAIDANG_DB_PORT:=}"
: "${KEAIDANG_DB_NAME:=}"
: "${KEAIDANG_DB_USER:=}"
: "${KEAIDANG_DB_PASSWORD:=}"
: "${KEAIDANG_RSPAMD_DKIM_DIR:=/var/lib/rspamd/dkim}"
: "${KEAIDANG_RSPAMD_DKIM_SYNC_SECONDS:=60}"

chown_dkim_dir() {
	if id _rspamd >/dev/null 2>&1; then
		chown -R _rspamd:_rspamd "$KEAIDANG_RSPAMD_DKIM_DIR" 2>/dev/null || true
	elif id rspamd >/dev/null 2>&1; then
		chown -R rspamd:rspamd "$KEAIDANG_RSPAMD_DKIM_DIR" 2>/dev/null || true
	fi
}

sync_keys() {
	mkdir -p "$KEAIDANG_RSPAMD_DKIM_DIR"
	rows_file="$(mktemp)"
	chmod 0600 "$rows_file"
	trap 'rm -f "$rows_file"' EXIT HUP INT TERM
	case "$(printf '%s' "$KEAIDANG_DB_DRIVER" | tr '[:upper:]' '[:lower:]')" in
	'' | sqlite | sqlite3)
		if [ ! -f "$KEAIDANG_DB_PATH" ]; then
			rm -f "$rows_file"
			trap - EXIT HUP INT TERM
			chown_dkim_dir
			return 0
		fi
		sqlite3 -separator '|' "$KEAIDANG_DB_PATH" "SELECT name,dkim_selector,dkim_private_key FROM domains WHERE status='active';" >"$rows_file"
		;;
	mysql)
		MYSQL_PWD="$KEAIDANG_DB_PASSWORD" mysql --protocol=TCP --host="$KEAIDANG_DB_HOST" --port="$KEAIDANG_DB_PORT" --user="$KEAIDANG_DB_USER" --database="$KEAIDANG_DB_NAME" --batch --raw --skip-column-names --execute="SELECT CONCAT_WS('|',name,dkim_selector,dkim_private_key) FROM domains WHERE status='active'" >"$rows_file"
		;;
	pg | pgsql | postgres | postgresql)
		PGPASSWORD="$KEAIDANG_DB_PASSWORD" psql --host="$KEAIDANG_DB_HOST" --port="$KEAIDANG_DB_PORT" --username="$KEAIDANG_DB_USER" --dbname="$KEAIDANG_DB_NAME" --no-align --tuples-only --field-separator='|' --command="SELECT name,dkim_selector,dkim_private_key FROM domains WHERE status='active'" >"$rows_file"
		;;
	*)
		echo "error: unsupported KEAIDANG_DB_DRIVER=$KEAIDANG_DB_DRIVER" >&2
		return 1
		;;
	esac

	while IFS='|' read -r domain selector private_key; do
		[ -n "$domain" ] || continue
		[ -n "$selector" ] || selector="keaidang"
		keyfile="$KEAIDANG_RSPAMD_DKIM_DIR/${domain}.${selector}.key"
		tmpfile="${keyfile}.tmp"
		printf '%s' "$private_key" | base64 -d >"$tmpfile"
		chmod 0640 "$tmpfile"
		mv "$tmpfile" "$keyfile"
	done <"$rows_file"

	rm -f "$rows_file"
	trap - EXIT HUP INT TERM

	chown_dkim_dir
}

if [ "${1:-}" = "--once" ]; then
	sync_keys
	exit 0
fi

while true; do
	sync_keys || true
	sleep "$KEAIDANG_RSPAMD_DKIM_SYNC_SECONDS"
done
