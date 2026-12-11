#!/bin/sh
set -e

if command -v systemd-sysusers >/dev/null 2>&1; then
	systemd-sysusers ravnd.conf
elif ! id ravnd >/dev/null 2>&1; then
	useradd --system --home-dir /var/lib/ravnd --no-create-home --shell /usr/sbin/nologin ravnd
fi

if [ -d /run/systemd/system ]; then
	systemctl daemon-reload
	systemctl try-restart ravnd.service || true
fi

if ! systemctl is-enabled ravnd.service >/dev/null 2>&1; then
	echo "ravnd is installed. Start it now and at every boot with:"
	echo "  sudo systemctl enable --now ravnd"
	echo "Then add a host with:"
	echo "  sudo ravnd agent enroll"
fi
