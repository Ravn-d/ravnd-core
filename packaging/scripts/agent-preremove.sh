#!/bin/sh
set -e

case "${1:-}" in
	0 | remove | purge)
		if [ -d /run/systemd/system ]; then
			systemctl disable --now ravnd-agent.service >/dev/null 2>&1 || true
		fi
		;;
esac
