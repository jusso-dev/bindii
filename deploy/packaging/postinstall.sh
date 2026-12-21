#!/bin/sh
# Bindii package post-install: create the service account, fix ownership
# of the configuration, and reload systemd. Never starts or enables the
# service: review /etc/bindii/bindii.yaml first.
set -e

if ! getent group bindii >/dev/null 2>&1; then
	groupadd --system bindii
fi
if ! getent passwd bindii >/dev/null 2>&1; then
	useradd --system --gid bindii --home-dir /var/lib/bindii --no-create-home \
		--shell /usr/sbin/nologin --comment "Bindii behavioural firewall" bindii
fi

# Configuration: readable by the service group, writable by root only.
# Only on first install (deb: no previous version in $2; rpm: $1 is 1),
# so an operator's own ownership and mode survive upgrades.
if [ -z "${2:-}" ] && [ "${1:-}" != "2" ]; then
	chown root:bindii /etc/bindii /etc/bindii/bindii.yaml
	chmod 0750 /etc/bindii
	chmod 0640 /etc/bindii/bindii.yaml
fi

if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
	if systemctl is-active --quiet bindii.service; then
		# An upgrade: restart onto the new binary.
		systemctl try-restart bindii.service >/dev/null 2>&1 || true
	fi
fi

cat <<'MSG'
Bindii is installed but not started. Next steps:
  1. Edit /etc/bindii/bindii.yaml (upstream.url, server.listen).
  2. bindii config validate --config /etc/bindii/bindii.yaml
  3. systemctl enable --now bindii
It starts in shadow mode; see /usr/share/doc/bindii/operator-guide.md.
MSG
