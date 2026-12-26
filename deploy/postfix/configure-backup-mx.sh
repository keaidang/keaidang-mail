#!/bin/sh
set -eu

BACKUP_DOMAINS="${KEAIDANG_BACKUP_MX_DOMAINS:-}"
RELAY_HOST="${KEAIDANG_BACKUP_MX_RELAY_HOST:-}"
TRUSTED_IPS="${KEAIDANG_TRUSTED_RELAY_IPS:-}"

if [ -n "$BACKUP_DOMAINS" ] && [ -n "$RELAY_HOST" ]; then
	: >/etc/postfix/relay_domains
	: >/etc/postfix/transport
	OLD_IFS="$IFS"
	IFS=','
	for raw_dom in $BACKUP_DOMAINS; do
		dom="$(printf '%s' "$raw_dom" | tr '[:upper:]' '[:lower:]' | tr -d ' \t\r\n')"
		if [ -n "$dom" ]; then
			printf '%s OK\n' "$dom" >>/etc/postfix/relay_domains
			printf '%s smtp:%s\n' "$dom" "$RELAY_HOST" >>/etc/postfix/transport
		fi
	done
	IFS="$OLD_IFS"
	postmap /etc/postfix/relay_domains
	postmap /etc/postfix/transport
	postconf -e "relay_domains = hash:/etc/postfix/relay_domains"
	postconf -e "transport_maps = hash:/etc/postfix/transport"
	postconf -e "maximal_queue_lifetime = 7d"
	postconf -e "bounce_queue_lifetime = 7d"
	postconf -e "minimal_backoff_time = 120s"
	postconf -e "maximal_backoff_time = 1800s"
fi

if [ -n "$TRUSTED_IPS" ]; then
	BASE_NETS="127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128"
	EXTRA_NETS="$(printf '%s' "$TRUSTED_IPS" | tr ',' ' ')"
	postconf -e "mynetworks = ${BASE_NETS} ${EXTRA_NETS}"

	RSPAMD_IP_LIST=""
	OLD_IFS="$IFS"
	IFS=','
	for raw_ip in $TRUSTED_IPS; do
		ip="$(printf '%s' "$raw_ip" | tr -d ' \t\r\n')"
		if [ -n "$ip" ]; then
			if [ -n "$RSPAMD_IP_LIST" ]; then
				RSPAMD_IP_LIST="${RSPAMD_IP_LIST}, \"${ip}\""
			else
				RSPAMD_IP_LIST="\"${ip}\""
			fi
		fi
	done
	IFS="$OLD_IFS"
	if [ -n "$RSPAMD_IP_LIST" ]; then
		cat >/etc/rspamd/local.d/settings.conf <<EOF
peer_backup_mx {
  id = "peer_backup_mx";
  priority = high;
  ip = [${RSPAMD_IP_LIST}];
  apply {
    groups_disabled = ["spf", "rbl"];
  }
}
EOF
	fi
fi
