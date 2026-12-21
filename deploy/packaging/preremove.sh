#!/bin/sh
# Bindii package pre-remove: stop the services on removal (not on upgrade).
set -e
# deb passes "remove" or "upgrade"; rpm passes the number of versions that
# will remain (0 on removal).
case "$1" in
	remove|purge|0)
		if [ -d /run/systemd/system ]; then
			systemctl disable --now bindii-bouncer-nft.service >/dev/null 2>&1 || true
			systemctl disable --now bindii.service >/dev/null 2>&1 || true
		fi
		;;
esac
