#!/bin/sh
# bindii-bouncer-nft post-install: reload systemd and, on an upgrade,
# restart a running bouncer onto the new binary. Never starts or enables it:
# it needs a key first (/etc/bindii/nft.key).
set -e
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
	systemctl try-restart bindii-bouncer-nft.service >/dev/null 2>&1 || true
fi
