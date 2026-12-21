#!/bin/sh
# Bindii package post-remove. State in /var/lib/bindii (decisions, keys,
# the admin token) and the configuration are kept unless the package is
# purged (deb) so a reinstall picks up where it left off.
set -e
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
fi
if [ "$1" = "purge" ]; then
	rm -rf /var/lib/bindii /var/log/bindii
fi
