#!/bin/sh
# Bindii package post-install: create the service account, fix ownership
# of the configuration, and reload systemd. An upgrade restarts a running
# service. Never starts or enables it otherwise: review
# /etc/bindii/bindii.yaml first.
set -e

if ! getent group bindii >/dev/null 2>&1; then
	groupadd --system bindii
fi
if ! getent passwd bindii >/dev/null 2>&1; then
	useradd --system --gid bindii --home-dir /var/lib/bindii --no-create-home \
		--shell /usr/sbin/nologin --comment "Bindii behavioural firewall" bindii
fi

# First install or upgrade? deb: no previous version in $2; rpm: $1 is 1.
first=no
if [ -z "${2:-}" ] && [ "${1:-}" != "2" ]; then
	first=yes
fi

# Configuration: readable by the service group, writable by root only.
# Only on first install, so an operator's own ownership and mode survive
# upgrades.
if [ "$first" = yes ]; then
	chown root:bindii /etc/bindii /etc/bindii/bindii.yaml
	chmod 0750 /etc/bindii
	chmod 0640 /etc/bindii/bindii.yaml
fi

running=no
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
	if systemctl is-active --quiet bindii.service; then
		running=yes
	fi
fi

if [ "$running" = yes ]; then
	# Restart onto the new binary, but only if that takes the configuration.
	# Otherwise it would not start, and the site behind it would be gone. A
	# reload checks it with the new binary, as the service and with its
	# environment (ExecReload in the unit), and fails if it is not valid. An
	# operator's own unit may have no ExecReload.
	valid=yes
	problems=$(/usr/bin/bindii config validate --config /etc/bindii/bindii.yaml 2>&1) || valid=no
	if [ "$(systemctl show -p CanReload --value bindii.service 2>/dev/null)" != no ]; then
		if systemctl reload bindii.service >/dev/null 2>&1; then
			valid=yes
		else
			[ "$valid" = no ] || problems="The file is valid by itself, but not with the environment of the service."
			valid=no
		fi
	fi
	if [ "$valid" = no ]; then
		cat <<MSG
WARNING: the new version of Bindii does not accept the configuration:

$problems
See also: journalctl -u bindii

The previous version is still running, until the service or the host is
restarted. Correct the configuration, then:
  1. bindii config validate
  2. systemctl restart bindii
MSG
	elif systemctl try-restart bindii.service >/dev/null 2>&1 && sleep 3 && systemctl is-active --quiet bindii.service; then
		echo "Bindii has been restarted onto the new version."
	else # it did not start, or ended at once, because the port is taken for example
		echo "WARNING: Bindii could not be restarted onto the new version, and may not be"
		echo "running. See: systemctl status bindii; journalctl -u bindii"
	fi
elif [ "$first" = yes ]; then
	cat <<'MSG'
Bindii is installed but not started. Next steps:
  1. Edit /etc/bindii/bindii.yaml (upstream.url, server.listen).
  2. bindii config validate
  3. systemctl enable --now bindii
It starts in shadow mode; see /usr/share/doc/bindii/operator-guide.md.
MSG
fi
