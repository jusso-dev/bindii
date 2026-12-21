#!/bin/sh
# bindii-bouncer-nft pre-remove: on removal (not upgrade) stop the bouncer
# and remove its firewall table, so no CAP_NET_ADMIN process or stale
# block rules are left behind. Blocked addresses are released.
set -e
case "$1" in
	remove|purge|0)
		if [ -d /run/systemd/system ]; then
			systemctl disable --now bindii-bouncer-nft.service >/dev/null 2>&1 || true
		fi
		/usr/bin/bindii-bouncer-nft -uninstall >/dev/null 2>&1 || true
		;;
esac
