#!/bin/sh
# bindii-bouncer-nft post-remove: reload systemd; purge removes the cache.
set -e
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
fi
if [ "$1" = "purge" ]; then
	rm -rf /var/lib/bindii-bouncer-nft /var/lib/private/bindii-bouncer-nft
fi
