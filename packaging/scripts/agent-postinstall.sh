#!/bin/sh
set -e

if command -v systemd-sysusers >/dev/null 2>&1; then
	systemd-sysusers ravnd-agent.conf
elif ! id ravnd-agent >/dev/null 2>&1; then
	useradd --system --no-create-home --shell /usr/sbin/nologin ravnd-agent
fi

install -d -m 0750 -o root -g ravnd-agent /etc/ravnd

if [ -d /run/systemd/system ]; then
	systemctl daemon-reload
	systemctl try-restart ravnd-agent.service || true
fi

if [ ! -f /etc/ravnd/agent.json ]; then
	echo "ravnd-agent is installed. It is not connected to a server yet."
	echo "On the ravnd server, run: sudo ravnd agent enroll"
	echo "Then, on this machine, use the values it prints:"
	echo "  sudo ravnd-agent -enroll -server URL -join CODE -fingerprint FINGERPRINT"
	echo "  sudo systemctl enable --now ravnd-agent"
fi
