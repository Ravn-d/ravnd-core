#!/bin/sh
set -eu

REPO="Ravn-d/ravnd-core"
BASE_URL="${RAVND_BASE_URL:-https://github.com/$REPO/releases}"
INSTALL_DIR="${RAVND_INSTALL_DIR:-/usr/local/bin}"
VERSION="${RAVND_VERSION:-}"
TAG=""
WANT_PROGRAMS="no"
WANT_FILES="no"
NO_PROGRAMS="no"
NO_FILES="no"
FEATURES="${RAVND_FEATURES:-}"
AUDIT_RULES="/etc/audit/rules.d/ravnd.rules"
PROGRAMS_MARK="/etc/ravnd/record-programs"
FILES_RULES="/etc/audit/rules.d/ravnd-files.rules"
WATCH_LIST="/etc/ravnd/watch.list"
PORT="${RAVND_PORT:-8080}"
SERVER_USER="ravnd"
DATA_DIR="/var/lib/ravnd"
AGENT_USER="ravnd-agent"
AGENT_STATE_DIR="/var/lib/ravnd-agent"
START_STEP=""
UNIT_READY=""
CONFIG_DIR="/etc/ravnd"
UNIT_DIR="/etc/systemd/system"
WANT_SERVICE="yes"
WANT_ENROLL="yes"
ASSUME_YES="no"
SERVER_HOST=""
HOST_NOTE=""
PORT_NOTE=""
OWN_PORT=""
KEEP="${RAVND_KEEP:-90d}"
FRESH_SERVER="yes"
SERVICE_PLAN="yes"
JOIN_SERVER=""
JOIN_CODE=""
JOIN_FINGERPRINT=""
JOIN_AGENT_ID=""
PURGE="no"
WORK=""

LABEL_WIDTH=34
BAR_WIDTH=24
DOTS="................................................"
HASHES="################################################"
DASHES="------------------------------------------------"
RULE="  ------------------------------------------------------------"
CURRENT=""
ROOT_READY="no"
UI_TTY="no"
UI_COLOR="no"
if [ -t 1 ]; then
	UI_TTY="yes"
	if [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ]; then
		UI_COLOR="yes"
	fi
fi

paint() {
	if [ "$UI_COLOR" = yes ]; then
		printf '\033[%sm%s\033[0m' "$1" "$2"
	else
		printf '%s' "$2"
	fi
}

leader() {
	count=$((LABEL_WIDTH - ${#1}))
	[ "$count" -ge 3 ] || count=3
	printf '%s' "$DOTS" | cut -c1-"$count"
}

status_line() {
	printf '  '
	paint "$1" "$2"
	if [ -n "$4" ]; then
		printf ' %s %s %s' "$3" "$(leader "$3")" "$4"
	else
		printf ' %s' "$3"
	fi
}

clear_line() {
	if [ "$UI_TTY" = yes ]; then
		printf '\r\033[K'
	fi
}

step() {
	CURRENT="$1"
	if [ "$UI_TTY" = yes ]; then
		status_line "0" "[ .. ]" "$1" ""
	fi
}

ok() {
	clear_line
	status_line "32" "[ OK ]" "$CURRENT" "${1:-}"
	printf '\n'
	CURRENT=""
}

note() {
	printf '  '
	paint "36" "[INFO]"
	printf ' %s\n' "$*"
}

say() { printf '%s\n' "$*"; }

fail() {
	if [ -n "$CURRENT" ]; then
		clear_line
		status_line "31" "[FAIL]" "$CURRENT" ""
		printf '\n'
		CURRENT=""
	fi
	printf '\n  install.sh: %s\n' "$*" >&2
	exit 1
}

banner() {
	if [ "$UI_TTY" = yes ]; then
		printf '\n'
		[ "$UI_COLOR" = yes ] && printf '\033[35m'
		cat <<'EOF'
               ::::
          :: :#####:                     ::
        :###########                   =::::=
       :##############                ###:::::
      :##############        ###   #########
      ##############       ##############:
      #############:   ###############:#
       ##############################
      :############################
     :=#=#####################:#
    ##==####################:::
      :###################:
         :#############
           ###############
             ######:#########
             #####:::: #########==
             ## ###:#    ########::
                  #        ######:::
                            :::::
EOF
		[ "$UI_COLOR" = yes ] && printf '\033[0m'
	fi
	printf '\n  ravnd %s\n%s\n' "$1" "$RULE"
}

usage() {
	cat <<'EOF'
Install ravnd from the latest GitHub release.

Usage:
  install.sh                 Install the ravnd server. On Linux with systemd it becomes a
                             service that starts now and at every boot. In a terminal it
                             shows the settings first and waits for Enter.
  install.sh --yes           Do not ask. Use the settings that were found or given.
  install.sh --address NAME  The name or IP address that hosts use to reach this server.
  install.sh --keep PERIOD   How long a new server keeps logs: for example 90d, 1y or forever.
                             Default: 90d. An existing server keeps its own setting.
  install.sh --features LIST Turn on only these features, for example auth or auth,programs.
                             The others are turned off. Default: all (auth,programs,files).
  install.sh --no-service    Install the ravnd program only.
  install.sh --no-enroll     Do not make a join code for a first host at the end.
  install.sh agent --server URL --join CODE --fingerprint FP
                             Install the Linux agent on a host, connect it to the server and
                             start it. The server prints this whole line: sudo ravnd agent enroll
  install.sh agent --agent-id NAME ...   Use NAME for this host instead of its host name.
  install.sh agent           Install the Linux agent only. It does not start.
  install.sh agent --programs ...   Also record each program that starts on this host. This
                             installs auditd when it is missing, and adds one audit rule.
  install.sh agent --files ...   Also record reads and changes of password and key files,
                             such as ~/.ssh, ~/.aws and /etc/shadow, plus the paths in
                             /etc/ravnd/watch.list. It checks the paths again at boot
                             and every 5 minutes.
  install.sh agent --no-programs   Stop recording program starts on this host.
  install.sh agent --no-files      Stop watching password and key files on this host.
  install.sh update          Show the installed version and the newest version, and ask
                             before it installs the newest one. Data and config stay.
  install.sh uninstall       Remove the programs and services. Data and config stay.
  install.sh uninstall --purge   Also remove the data, the config and the service users.
  install.sh --help          Show this text.

Settings (environment variables):
  RAVND_VERSION       Install this version, for example 0.4.0. Default: the latest release.
                      "nightly" is the build of last night from the main branch.
  RAVND_INSTALL_DIR   Where to put the program. Default: /usr/local/bin.
  RAVND_PORT          The port of the server service. Default: 8080, or the next free port.
  RAVND_KEEP          The same as --keep.
  RAVND_FEATURES      The same as --features.
  NO_COLOR            Set it to print without colors.

The script checks the SHA-256 checksum of every file before it installs anything.
EOF
}

need() {
	command -v "$1" >/dev/null 2>&1 || fail "'$1' is not installed. Install it and run the script again."
}

get_root() {
	[ "$ROOT_READY" = no ] || return 0
	ROOT_READY="yes"
	[ "$(id -u)" -ne 0 ] || return 0
	command -v sudo >/dev/null 2>&1 || fail "this step needs root. Run the script as root, or install sudo."
	CURRENT="Administrator rights (sudo)"
	if [ "$UI_TTY" = yes ]; then
		status_line "0" "[ .. ]" "$CURRENT" ""
		printf '\n'
	fi
	sudo -v || fail "sudo did not give administrator rights."
	if [ "$UI_TTY" = yes ]; then
		printf '\033[1A'
	fi
	ok
}

as_root() {
	if [ "$(id -u)" -eq 0 ]; then
		"$@"
	else
		sudo "$@"
	fi
}

detect_os() {
	case "$(uname -s)" in
		Linux) echo linux ;;
		Darwin) echo darwin ;;
		*) fail "ravnd has no release for $(uname -s). Build it from source: https://github.com/$REPO" ;;
	esac
}

detect_arch() {
	case "$(uname -m)" in
		x86_64 | amd64) echo amd64 ;;
		aarch64 | arm64) echo arm64 ;;
		*) fail "ravnd has no release for the $(uname -m) processor. Build it from source: https://github.com/$REPO" ;;
	esac
}

latest_version() {
	url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$BASE_URL/latest")" ||
		fail "could not find the latest release at $BASE_URL/latest"
	tag="${url##*/}"
	case "$tag" in
		v[0-9]*) echo "${tag#v}" ;;
		*) fail "could not read a version from $url" ;;
	esac
}

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | cut -d' ' -f1
	else
		fail "neither sha256sum nor shasum is installed, so the download cannot be checked."
	fi
}

file_size() {
	if [ -f "$1" ]; then
		wc -c < "$1" | tr -d ' '
	else
		echo 0
	fi
}

human_size() {
	awk -v b="$1" 'BEGIN {
		if (b >= 1048576) printf "%.1f MB", b / 1048576
		else if (b >= 1024) printf "%.0f KB", b / 1024
		else printf "%d B", b
	}'
}

draw_bar() {
	if [ "$3" -gt 0 ]; then
		percent=$(($2 * 100 / $3))
		[ "$percent" -le 100 ] || percent=100
		filled=$((percent * BAR_WIDTH / 100))
		done_part=""
		[ "$filled" -eq 0 ] || done_part="$(printf '%s' "$HASHES" | cut -c1-"$filled")"
		rest_part=""
		[ "$filled" -eq "$BAR_WIDTH" ] || rest_part="$(printf '%s' "$DASHES" | cut -c1-$((BAR_WIDTH - filled)))"
		printf '\r\033[K  [ .. ] %s [%s%s] %3d%%' "$1" "$done_part" "$rest_part" "$percent"
	else
		printf '\r\033[K  [ .. ] %s %s' "$1" "$(human_size "$2")"
	fi
}

download() {
	url="$BASE_URL/download/$TAG/$1"
	dest="$WORK/$1"
	step "$2"
	if [ "$UI_TTY" != yes ]; then
		curl -fsSL -o "$dest" "$url" || fail "could not download $1 for version $VERSION"
		ok "$(human_size "$(file_size "$dest")")"
		return
	fi
	total="$(curl -fsSLI "$url" 2>/dev/null | tr -d '\r' |
		awk 'tolower($1) == "content-length:" { v = $2 } END { print v + 0 }')"
	curl -fsSL -o "$dest" "$url" 2>/dev/null &
	pid=$!
	while kill -0 "$pid" 2>/dev/null; do
		draw_bar "$2" "$(file_size "$dest")" "$total"
		sleep 0.1
	done
	wait "$pid" || fail "could not download $1 for version $VERSION"
	draw_bar "$2" "$total" "$total"
	ok "$(human_size "$(file_size "$dest")")"
}

verify() {
	step "Verify SHA-256 of $2"
	want="$(awk -v f="$1" '$2 == f { print $1 }' "$WORK/SHA256SUMS")"
	[ -n "$want" ] || fail "SHA256SUMS of version $VERSION has no entry for $1"
	got="$(sha256_of "$WORK/$1")"
	[ "$got" = "$want" ] || fail "checksum of $1 is wrong. Expected $want, got $got. Nothing was installed."
	ok "$(printf '%s' "$got" | cut -c1-16)..."
}

writable_dir() {
	dir="$1"
	while [ ! -e "$dir" ]; do
		dir="$(dirname "$dir")"
	done
	[ -d "$dir" ] && [ -w "$dir" ]
}

install_program() {
	if writable_dir "$INSTALL_DIR"; then
		step "Install $2"
		install -d -m 0755 "$INSTALL_DIR"
		install -m 0755 "$WORK/$1" "$INSTALL_DIR/$2"
	else
		get_root
		step "Install $2"
		as_root install -d -m 0755 "$INSTALL_DIR"
		as_root install -m 0755 "$WORK/$1" "$INSTALL_DIR/$2"
	fi
	ok "$INSTALL_DIR/$2"
}

prepare() {
	need curl
	need awk
	need install
	step "Detect system"
	os="$(detect_os)"
	arch="$(detect_arch)"
	ok "$os/$arch"
	step "Find release"
	resolve_version
	ok "$VERSION"
	WORK="$(mktemp -d)"
	trap 'rm -rf "$WORK"' EXIT
}

can_ask() {
	[ "$ASSUME_YES" = no ] && [ "$UI_TTY" = yes ] && (: < /dev/tty) 2>/dev/null
}

ask() {
	printf '  %s [%s]: ' "$1" "$2"
	REPLY=""
	IFS= read -r REPLY < /dev/tty || REPLY=""
	[ -n "$REPLY" ] || REPLY="$2"
}

ask_yes_no() {
	while :; do
		ask "$1 (yes or no)" "$2"
		case "$REPLY" in
			y | Y | yes | Yes | YES) REPLY="yes"; return ;;
			n | N | no | No | NO) REPLY="no"; return ;;
		esac
		printf '  Please answer yes or no.\n'
	done
}

valid_port() {
	case "$1" in
		'' | *[!0-9]*) return 1 ;;
	esac
	[ "${#1}" -le 5 ] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

port_in_use() {
	command -v ss >/dev/null 2>&1 || return 1
	[ -n "$(ss -ltnH "sport = :$1" 2>/dev/null)" ]
}

installed_port() {
	[ -f "$UNIT_DIR/ravnd.service" ] || return 0
	sed -n 's/^ExecStart=.* --port \([0-9][0-9]*\).*/\1/p' "$UNIT_DIR/ravnd.service" | head -n 1
}

port_usable() {
	[ "$1" = "$OWN_PORT" ] || ! port_in_use "$1"
}

choose_port() {
	OWN_PORT="$(installed_port)"
	if [ -n "${RAVND_PORT:-}" ]; then
		valid_port "$PORT" || fail "RAVND_PORT must be a number from 1 to 65535, got: $PORT"
		port_usable "$PORT" || fail "port $PORT is in use by another program. Give a free one with RAVND_PORT."
		PORT_NOTE="set with RAVND_PORT"
		return
	fi
	if [ -n "$OWN_PORT" ]; then
		PORT="$OWN_PORT"
		PORT_NOTE="kept from the installed service"
		return
	fi
	candidate=8080
	while [ "$candidate" -le 8099 ]; do
		if ! port_in_use "$candidate"; then
			PORT="$candidate"
			PORT_NOTE="free"
			[ "$candidate" = 8080 ] || PORT_NOTE="8080 is in use; this is the next free port"
			return
		fi
		candidate=$((candidate + 1))
	done
	fail "no port from 8080 to 8099 is free. Give one with RAVND_PORT."
}

find_addresses() {
	ADDR_HOST="$(hostname 2>/dev/null || echo localhost)"
	ADDR_LAN=""
	ADDR_TAILNET=""
	if command -v ip >/dev/null 2>&1; then
		ADDR_LAN="$(ip -4 route get 1.1.1.1 2>/dev/null |
			awk '{ for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit } }')"
	fi
	if command -v tailscale >/dev/null 2>&1; then
		ADDR_TAILNET="$(tailscale status --self=true --peers=false --json 2>/dev/null |
			sed -n 's/.*"DNSName": *"\([^"]*[^".]\)\.*".*/\1/p' | head -n 1)"
		[ -n "$ADDR_TAILNET" ] || ADDR_TAILNET="$(tailscale ip -4 2>/dev/null | head -n 1)"
	fi
	if [ -n "$SERVER_HOST" ]; then
		HOST_NOTE="set with --address"
		return
	fi
	if [ -f "$UNIT_DIR/ravnd.service" ]; then
		get_root
		saved="$(as_root cat "$DATA_DIR/server-host" 2>/dev/null || true)"
		if SERVER_HOST="$(clean_address "$saved")"; then
			HOST_NOTE="kept from the installed service"
			return
		fi
	fi
	SERVER_HOST="$ADDR_HOST"
	HOST_NOTE="the host name of this machine"
}

clean_address() {
	value="${1#https://}"
	value="${value#http://}"
	value="${value%%/*}"
	case "$value" in
		\[*) ;;
		*:*) value="${value%%:*}" ;;
	esac
	case "$value" in
		'' | *[!A-Za-z0-9._:\[\]-]*) return 1 ;;
	esac
	printf '%s' "$value"
}

review_line() {
	printf '    %s %s %s\n' "$1" "$(leader "$1")" "$2"
}

valid_keep() {
	case "$1" in
		forever) return 0 ;;
		'' | *[!0-9dwy]* | [dwy]* | 0*) return 1 ;;
		*[0-9]d | *[0-9]w | *[0-9]y) ;;
		*) return 1 ;;
	esac
	case "${1%?}" in
		*[!0-9]*) return 1 ;;
	esac
	return 0
}

keep_words() {
	if [ "$KEEP" = forever ]; then
		printf 'forever (nothing is deleted)'
	else
		printf '%s, then they are deleted' "$KEEP"
	fi
}

change_keep() {
	while :; do
		ask "Keep logs for (for example 90d, 12w, 1y, or forever)" "$KEEP"
		if valid_keep "$REPLY"; then
			KEEP="$REPLY"
			return
		fi
		printf '  A period is a number with d, w or y, or the word forever.\n'
	done
}

show_review() {
	printf '\n  Settings\n'
	review_line "Version" "$VERSION"
	review_line "Program folder" "$INSTALL_DIR"
	if [ -f "$INSTALL_DIR/ravnd" ]; then
		review_line "Installed now" "an older install is replaced; its data is kept"
	fi
	if [ "$SERVICE_PLAN" != yes ]; then
		review_line "Service" "no ($SERVICE_NOTE)"
		return
	fi
	review_line "Service" "yes, starts now and at every boot"
	review_line "Port" "$PORT ($PORT_NOTE)"
	review_line "Address for hosts" "$SERVER_HOST ($HOST_NOTE)"
	if [ "$FRESH_SERVER" = yes ]; then
		review_line "Keep logs for" "$(keep_words)"
	else
		review_line "Keep logs for" "as set on this server (see: sudo ravnd retention show)"
	fi
	review_line "Code for a first host" "$WANT_ENROLL"
}

change_port() {
	while :; do
		ask "Port of the server" "$PORT"
		if ! valid_port "$REPLY"; then
			printf '  A port is a number from 1 to 65535.\n'
		elif ! port_usable "$REPLY"; then
			printf '  Port %s is in use by another program.\n' "$REPLY"
		else
			[ "$REPLY" = "$PORT" ] || PORT_NOTE="you chose it"
			PORT="$REPLY"
			return
		fi
	done
}

change_address() {
	printf '\n  Hosts use this address to reach the server. Pick one they can all reach.\n'
	printf '    1  %s (the host name of this machine)\n' "$ADDR_HOST"
	[ -z "$ADDR_LAN" ] || printf '    2  %s (its address on the local network)\n' "$ADDR_LAN"
	[ -z "$ADDR_TAILNET" ] || printf '    3  %s (its name on the tailnet)\n' "$ADDR_TAILNET"
	while :; do
		ask "A number, or type a name or an address" "$SERVER_HOST"
		case "$REPLY" in
			1) SERVER_HOST="$ADDR_HOST"; HOST_NOTE="the host name of this machine"; return ;;
			2) if [ -n "$ADDR_LAN" ]; then SERVER_HOST="$ADDR_LAN"; HOST_NOTE="local network"; return; fi ;;
			3) if [ -n "$ADDR_TAILNET" ]; then SERVER_HOST="$ADDR_TAILNET"; HOST_NOTE="tailnet"; return; fi ;;
			*[!0-9]*)
				if cleaned="$(clean_address "$REPLY")"; then
					[ "$cleaned" = "$SERVER_HOST" ] || HOST_NOTE="you chose it"
					SERVER_HOST="$cleaned"
					return
				fi
				;;
		esac
		printf '  That is not a number from the list, a name or an address.\n'
	done
}

change_settings() {
	printf '\n  Press Enter to keep a value.\n'
	if [ "$SERVICE_POSSIBLE" = yes ]; then
		ask_yes_no "Run ravnd as a service that starts at every boot" "$SERVICE_PLAN"
		SERVICE_PLAN="$REPLY"
		[ "$SERVICE_PLAN" = yes ] || SERVICE_NOTE="you chose the program only"
	fi
	[ "$SERVICE_PLAN" = yes ] || return 0
	change_port
	change_address
	ask_yes_no "Make a join code for a first host at the end" "$WANT_ENROLL"
	WANT_ENROLL="$REPLY"
	[ "$FRESH_SERVER" = yes ] || return 0
	change_keep
}

plan_server() {
	SERVICE_PLAN="yes"
	SERVICE_POSSIBLE="yes"
	SERVICE_NOTE=""
	if [ "$os" != linux ]; then
		SERVICE_NOTE="a service is set up on Linux only"
	elif ! command -v systemctl >/dev/null 2>&1 || [ ! -d /run/systemd/system ]; then
		SERVICE_NOTE="systemd is not running here"
	fi
	if [ -n "$SERVICE_NOTE" ]; then
		SERVICE_PLAN="no"
		SERVICE_POSSIBLE="no"
	elif [ "$WANT_SERVICE" = no ]; then
		SERVICE_PLAN="no"
		SERVICE_NOTE="--no-service was given"
	fi
	valid_keep "$KEEP" || fail "the period to keep logs must be a number with d, w or y, or forever, got: $KEEP"
	if [ -f "$UNIT_DIR/ravnd.service" ] || [ -d "$DATA_DIR" ]; then
		FRESH_SERVER="no"
	fi
	if [ "$SERVICE_POSSIBLE" = yes ]; then
		choose_port
		find_addresses
	fi
	show_review
	can_ask || return 0
	while :; do
		printf '\n  Press Enter to install with these settings, c to change them, q to stop: '
		REPLY=""
		IFS= read -r REPLY < /dev/tty || REPLY="q"
		case "$REPLY" in
			'' | y | Y | yes) break ;;
			c | C) change_settings; show_review ;;
			q | Q) printf '\n  Nothing was installed.\n\n'; exit 0 ;;
			*) printf '  Press Enter, c or q.\n' ;;
		esac
	done
	printf '\n'
}

install_server() {
	banner "server installer"
	prepare
	plan_server
	WANT_SERVICE="$SERVICE_PLAN"
	asset="ravnd_${VERSION}_${os}_${arch}"
	download SHA256SUMS "Download checksums"
	download "$asset" "Download ravnd"
	verify "$asset" "ravnd"
	install_program "$asset" ravnd
	if server_service_possible "$os"; then
		setup_server_service
		return
	fi
	cat <<EOF
$RULE
  ravnd $VERSION is installed.

  Next steps:
    ravnd init                      make the database in ./data/ravnd.db
    ravnd start                     start the server (HTTPS on port 8080)
    ravnd agent token create NAME   make a token for each agent

  Documentation: https://github.com/$REPO#readme

EOF
}

server_service_possible() {
	[ "$WANT_SERVICE" = yes ] || return 1
	[ "$1" = linux ] || return 1
	if ! command -v systemctl >/dev/null 2>&1 || [ ! -d /run/systemd/system ]; then
		note "systemd is not running here: program only, no service."
		return 1
	fi
	if ! "$INSTALL_DIR/ravnd" --help 2>/dev/null | grep -q 'installed server'; then
		note "Version $VERSION cannot run as a service yet: program only."
		return 1
	fi
	return 0
}

server_unit() {
	cat <<EOF
[Unit]
Description=ravnd security log server
Documentation=https://github.com/$REPO
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$INSTALL_DIR/ravnd --db-path $DATA_DIR/ravnd.db start --port $PORT
ExecReload=/bin/kill -HUP \$MAINPID
WorkingDirectory=$DATA_DIR
Restart=on-failure
RestartSec=5
User=$SERVER_USER
Group=$SERVER_USER
StateDirectory=ravnd
StateDirectoryMode=0750
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
EOF
}

wait_for_server() {
	step "Wait for the server to answer"
	ticks=0
	while [ "$ticks" -lt 120 ]; do
		if curl -fsk -o /dev/null "https://127.0.0.1:$PORT/health" 2>/dev/null; then
			ok "after $((ticks / 4)) s"
			return 0
		fi
		if [ "$UI_TTY" = yes ]; then
			case $((ticks % 4)) in
				0) frame='|' ;;
				1) frame='/' ;;
				2) frame='-' ;;
				*) frame='\' ;;
			esac
			printf '\r\033[K  [ %s  ] %s' "$frame" "$CURRENT"
		fi
		ticks=$((ticks + 1))
		sleep 0.25
	done
	return 1
}

set_retention() {
	[ "$FRESH_SERVER" = yes ] || return 0
	has_command retention || return 0
	step "Keep logs for"
	if as_root "$INSTALL_DIR/ravnd" retention set "$KEEP" >/dev/null 2>&1; then
		ok "$KEEP"
	else
		ok "not set; run: sudo ravnd retention set $KEEP"
	fi
}

set_features() {
	[ -n "$FEATURES" ] || return 0
	if ! has_command features; then
		note "This ravnd has no features command, so --features was not applied."
		return 0
	fi
	step "Turn on features"
	for name in auth programs files; do
		case ",$FEATURES," in
			*",$name,"*) action="enable" ;;
			*) action="disable" ;;
		esac
		as_root "$INSTALL_DIR/ravnd" features "$action" "$name" >/dev/null 2>&1 ||
			fail "could not $action the feature $name. Look at: sudo ravnd features list"
	done
	ok "$FEATURES"
}

check_choice_options() {
	for name in $(printf '%s' "$FEATURES" | tr ',' ' '); do
		case "$name" in
			auth | programs | files) ;;
			*) fail "--features: unknown feature '$name'. The features are auth, programs and files." ;;
		esac
	done
	[ "$WANT_PROGRAMS$NO_PROGRAMS" != yesyes ] || fail "--programs and --no-programs cannot be used together."
	[ "$WANT_FILES$NO_FILES" != yesyes ] || fail "--files and --no-files cannot be used together."
}

has_command() {
	if [ $# -eq 1 ]; then
		"$INSTALL_DIR/ravnd" --help 2>/dev/null | grep -q "^  $1 "
	else
		"$INSTALL_DIR/ravnd" "$1" --help 2>/dev/null | grep -q "^  $2 "
	fi
}

command_line() {
	printf '    %-37s%s\n' "$1" "$2"
}

server_commands() {
	command_line "sudo ravnd alerts list" "what the detection rules found"
	if has_command agent enroll; then
		command_line "sudo ravnd agent enroll" "add a host that sends logs"
		command_line "sudo ravnd agent list" "the hosts that send logs"
	else
		command_line "sudo ravnd agent token create NAME" "make a token for a host that sends logs"
	fi
	if has_command notify; then
		command_line "sudo ravnd notify add webhook" "get a message for each new alert"
	fi
	if has_command retention; then
		command_line "sudo ravnd retention show" "how long logs are kept, and the space they use"
	fi
	command_line "systemctl status ravnd" "is the server running"
	command_line "journalctl -u ravnd" "the server log"
}

save_server_host() {
	if [ -z "$SERVER_HOST" ] || [ "$SERVER_HOST" = "$(hostname 2>/dev/null || echo localhost)" ]; then
		as_root rm -f "$DATA_DIR/server-host"
		return
	fi
	step "Save the address for hosts"
	printf '%s\n' "$SERVER_HOST" > "$WORK/server-host"
	as_root install -m 0644 -o "$SERVER_USER" -g "$SERVER_USER" "$WORK/server-host" "$DATA_DIR/server-host"
	ok "$SERVER_HOST"
}

setup_server_service() {
	need useradd
	get_root
	step "Create user $SERVER_USER"
	if id "$SERVER_USER" >/dev/null 2>&1; then
		ok "already exists"
	else
		as_root useradd --system --home-dir "$DATA_DIR" --no-create-home --shell /usr/sbin/nologin "$SERVER_USER"
		ok
	fi
	step "Create data folder"
	as_root install -d -m 0750 -o "$SERVER_USER" -g "$SERVER_USER" "$DATA_DIR"
	ok "$DATA_DIR"
	save_server_host
	step "Install systemd service"
	server_unit > "$WORK/ravnd.service"
	as_root install -m 0644 "$WORK/ravnd.service" "$UNIT_DIR/ravnd.service"
	as_root systemctl daemon-reload
	as_root systemctl enable ravnd >/dev/null 2>&1
	ok "starts at every boot"
	step "Start ravnd"
	as_root systemctl restart ravnd
	ok "port $PORT"
	if ! wait_for_server; then
		clear_line
		status_line "31" "[FAIL]" "$CURRENT" ""
		printf '\n\n'
		CURRENT=""
		as_root journalctl -u ravnd --no-pager -n 20 >&2 || true
		fail "the ravnd service did not answer on port $PORT. Its last log lines are above."
	fi
	set_retention
	set_features
	fingerprint="$(as_root "$INSTALL_DIR/ravnd" tls fingerprint)"
	cat <<EOF
$RULE
  ravnd $VERSION is running, and it starts at every boot.

    Address      https://${SERVER_HOST:-localhost}:$PORT
    Fingerprint  $fingerprint
    Data         $DATA_DIR

  Use sudo for ravnd commands on this machine:
$(server_commands)

  Hosts that send logs must be able to reach port $PORT of this machine.
  Documentation: https://github.com/$REPO#readme

EOF
	first_host
}

first_host() {
	[ "$WANT_ENROLL" = yes ] || return 0
	has_command agent enroll || return 0
	as_root "$INSTALL_DIR/ravnd" agent enroll --url "https://${SERVER_HOST:-localhost}:$PORT" > "$WORK/enroll.out" 2>/dev/null || return 0
	printf '%s\n  Add your first host\n\n' "$RULE"
	sed 's/^./  &/' "$WORK/enroll.out"
	printf '  For a new code later: sudo ravnd agent enroll\n\n'
}

remove_service() {
	[ -f "$UNIT_DIR/$1.service" ] || return 0
	get_root
	step "Remove service $1"
	as_root systemctl disable --now "$1" >/dev/null 2>&1 || true
	as_root rm -f "$UNIT_DIR/$1.service"
	as_root systemctl daemon-reload
	ok
}

remove_program() {
	[ -f "$INSTALL_DIR/$1" ] || return 0
	if [ -w "$INSTALL_DIR" ]; then
		step "Remove program $1"
		rm -f "$INSTALL_DIR/$1"
	else
		get_root
		step "Remove program $1"
		as_root rm -f "$INSTALL_DIR/$1"
	fi
	ok "$INSTALL_DIR/$1"
}

remove_user() {
	id "$1" >/dev/null 2>&1 || return 0
	step "Remove user $1"
	as_root userdel "$1"
	ok
}

uninstall() {
	banner "uninstaller"
	remove_service ravnd-agent
	remove_service ravnd
	remove_watches
	remove_program ravnd
	remove_program ravnd-agent
	if [ "$PURGE" = yes ]; then
		get_root
		step "Remove data and config"
		as_root rm -rf "$DATA_DIR" "$AGENT_STATE_DIR" "$CONFIG_DIR"
		ok
		remove_user "$SERVER_USER"
		remove_user "$AGENT_USER"
		printf '%s\n  ravnd is removed from this machine.\n\n' "$RULE"
		return
	fi
	cat <<EOF
$RULE
  The programs and services are removed.
  The data in $DATA_DIR and the config in $CONFIG_DIR are kept.
  To remove them and the service users too, run: install.sh uninstall --purge

EOF
}

agent_groups() {
	groups=""
	for group in adm systemd-journal; do
		if getent group "$group" >/dev/null 2>&1; then
			groups="${groups:+$groups,}$group"
		fi
	done
	echo "$groups"
}

create_agent_user() {
	step "Create user $AGENT_USER"
	if id "$AGENT_USER" >/dev/null 2>&1; then
		ok "already exists"
		return
	fi
	groups="$(agent_groups)"
	if [ -n "$groups" ]; then
		as_root useradd --system --no-create-home --shell /usr/sbin/nologin --groups "$groups" "$AGENT_USER"
	else
		as_root useradd --system --no-create-home --shell /usr/sbin/nologin "$AGENT_USER"
	fi
	ok "${groups:+groups $groups}"
}

install_unit() {
	if ! command -v systemctl >/dev/null 2>&1 || [ ! -d "$UNIT_DIR" ]; then
		note "systemd was not found: no service was installed."
		START_STEP="sudo -u $AGENT_USER $INSTALL_DIR/ravnd-agent -config $CONFIG_DIR/agent.json"
		return
	fi
	START_STEP="sudo systemctl enable --now ravnd-agent && systemctl status ravnd-agent"
	step "Install systemd service"
	as_root install -m 0644 "$WORK/ravnd-agent.service" "$UNIT_DIR/ravnd-agent.service"
	as_root systemctl daemon-reload
	UNIT_READY="yes"
	if [ -n "$JOIN_CODE" ]; then
		ok
	else
		ok "not started yet"
	fi
}

install_agent() {
	banner "agent installer"
	check_join_options
	prepare
	[ "$os" = linux ] || fail "the agent runs on Linux only."
	need useradd
	asset="ravnd-agent_${VERSION}_linux_${arch}"
	download SHA256SUMS "Download checksums"
	download "$asset" "Download ravnd-agent"
	download ravnd-agent.service "Download service file"
	verify "$asset" "ravnd-agent"
	verify ravnd-agent.service "service file"
	get_root
	install_program "$asset" ravnd-agent
	create_agent_user
	step "Create config folder"
	as_root install -d -m 0750 -o root -g "$AGENT_USER" "$CONFIG_DIR"
	ok "$CONFIG_DIR"
	install_unit
	[ "$WANT_PROGRAMS" = no ] || setup_programs
	[ "$WANT_FILES" = no ] || setup_files
	[ "$NO_PROGRAMS" = no ] || remove_programs
	[ "$NO_FILES" = no ] || remove_files
	[ "$NO_PROGRAMS$NO_FILES" = nono ] || restart_if_active ravnd-agent
	if [ -n "$JOIN_CODE" ]; then
		connect_agent
		return
	fi
	if as_root test -f "$CONFIG_DIR/agent.json"; then
		restart_if_active ravnd-agent
		say "  ravnd-agent $VERSION is installed. It keeps its connection to the server."
		return
	fi
	cat <<EOF
$RULE
  ravnd-agent $VERSION is installed. It is not connected to a server yet.

  To connect it, run this on the ravnd server:
       sudo ravnd agent enroll
  It prints one line. Run that line on this machine.

  To set it up by hand instead, see: https://github.com/$REPO#add-an-agent
  Then start the agent:
       $START_STEP

EOF
}

check_join_options() {
	[ -n "$JOIN_SERVER$JOIN_CODE$JOIN_FINGERPRINT$JOIN_AGENT_ID" ] || return 0
	if [ -z "$JOIN_SERVER" ] || [ -z "$JOIN_CODE" ] || [ -z "$JOIN_FINGERPRINT" ]; then
		fail "to connect the agent, give --server, --join and --fingerprint together. The server prints the whole line: sudo ravnd agent enroll"
	fi
	case "$JOIN_SERVER" in
		https://*) ;;
		*) fail "--server must start with https://, got: $JOIN_SERVER" ;;
	esac
}

agent_message() {
	sed 's/^ravnd-agent: [0-9\/]* [0-9:]* //' "$1" | tail -n 1
}

enroll_agent() {
	if ! "$INSTALL_DIR/ravnd-agent" -h 2>&1 | grep -q -- '-enroll'; then
		fail "version $VERSION of the agent cannot connect itself to a server. Install a newer version, or set it up by hand: https://github.com/$REPO#add-an-agent"
	fi
	step "Connect to the server"
	set -- -enroll -config "$CONFIG_DIR/agent.json" -server "$JOIN_SERVER" -join "$JOIN_CODE" -fingerprint "$JOIN_FINGERPRINT"
	[ -z "$JOIN_AGENT_ID" ] || set -- "$@" -agent-id "$JOIN_AGENT_ID"
	if ! as_root "$INSTALL_DIR/ravnd-agent" "$@" > "$WORK/enroll.out" 2>&1; then
		fail "$(agent_message "$WORK/enroll.out")"
	fi
	ok "$JOIN_SERVER"
}

spin_while() {
	[ "$UI_TTY" = yes ] || return 0
	ticks=0
	while kill -0 "$1" 2>/dev/null; do
		case $((ticks % 4)) in
			0) frame='|' ;;
			1) frame='/' ;;
			2) frame='-' ;;
			*) frame='\' ;;
		esac
		printf '\r\033[K  [ %s  ] %s' "$frame" "$CURRENT"
		ticks=$((ticks + 1))
		sleep 0.25
	done
}

wait_for_first_line() {
	step "Wait for the first log line"
	attempt=0
	while [ "$attempt" -lt 3 ]; do
		sleep 1
		if command -v logger >/dev/null 2>&1; then
			logger -p authpriv.notice -t ravnd-install "ravnd-agent $VERSION is installed; this line checks that logs reach the server" || true
		fi
		as_root "$INSTALL_DIR/ravnd-agent" -check -wait 10s -above "$before" -config "$CONFIG_DIR/agent.json" > "$WORK/check.out" 2>&1 &
		pid=$!
		spin_while "$pid"
		if wait "$pid"; then
			lines="$(sed -n 's/.* has \([0-9]* lines*\) from it.*/\1/p' "$WORK/check.out")"
			ok "${lines:-connected}"
			return 0
		fi
		grep -q 'no new line arrived' "$WORK/check.out" || return 1
		attempt=$((attempt + 1))
	done
	return 1
}

connect_agent() {
	enroll_agent
	if [ -z "$UNIT_READY" ] || [ ! -d /run/systemd/system ]; then
		cat <<EOF
$RULE
  ravnd-agent $VERSION is installed and connected to $JOIN_SERVER.
  systemd is not running here, so it does not start by itself. Start it with:
       sudo -u $AGENT_USER $INSTALL_DIR/ravnd-agent -config $CONFIG_DIR/agent.json

EOF
		return
	fi
	before="$(as_root "$INSTALL_DIR/ravnd-agent" -check -config "$CONFIG_DIR/agent.json" 2>/dev/null | sed -n 's/.* has \([0-9]*\) lines* from it.*/\1/p')"
	before="${before:-0}"
	step "Start ravnd-agent"
	as_root systemctl enable ravnd-agent >/dev/null 2>&1
	as_root systemctl restart ravnd-agent
	ok "starts at every boot"
	if ! wait_for_first_line; then
		clear_line
		status_line "31" "[FAIL]" "$CURRENT" ""
		printf '\n\n'
		CURRENT=""
		as_root journalctl -u ravnd-agent --no-pager -n 20 >&2 || true
		if grep -q 'no new line arrived' "$WORK/check.out"; then
			fail "the agent is installed and the server accepts it, but no log line arrived in 30 seconds. The last log lines of the agent are above. Check that it can read the login log of this machine, then look on the server with: sudo ravnd agent list"
		fi
		fail "$(agent_message "$WORK/check.out")"
	fi
	cat <<EOF
$RULE
  This host now sends its logs to $JOIN_SERVER, and the agent starts at every boot.

    On the server     sudo ravnd agent list
    On this host      systemctl status ravnd-agent
                      journalctl -u ravnd-agent

EOF
}

resolve_version() {
	if [ "$VERSION" = nightly ]; then
		TAG="nightly"
		VERSION="$(curl -fsSL "$BASE_URL/download/nightly/VERSION" 2>/dev/null | tr -d '[:space:]')"
		case "$VERSION" in
			"" | *[!0-9A-Za-z.-]*) fail "could not find a nightly build at $BASE_URL/download/nightly" ;;
		esac
		return
	fi
	[ -n "$VERSION" ] || VERSION="$(latest_version)"
	VERSION="${VERSION#v}"
	TAG="v$VERSION"
}

installed_version() {
	[ -x "$INSTALL_DIR/$1" ] || return 0
	"$INSTALL_DIR/$1" "$2" 2>/dev/null | awk -v n="$3" 'NR == 1 { print $n }'
}

restart_if_active() {
	[ "$INSTALL_DIR" = /usr/local/bin ] || return 0
	command -v systemctl >/dev/null 2>&1 || return 0
	systemctl is-active --quiet "$1" || return 0
	get_root
	step "Restart $1"
	as_root systemctl restart "$1" || fail "could not restart $1. Look at: journalctl -u $1"
	ok
}

update_one() {
	download "$1" "Download $2"
	verify "$1" "$2"
	install_program "$1" "$2"
	restart_if_active "$2"
}

update() {
	banner "update"
	have_server="$(installed_version ravnd --version 3)"
	have_agent="$(installed_version ravnd-agent -version 2)"
	[ -n "$have_server$have_agent" ] || fail "no ravnd program is in $INSTALL_DIR. Install it first; see: install.sh --help"
	if [ -z "$VERSION" ]; then
		case "$have_server$have_agent" in
			*-g*) VERSION="nightly" ;;
		esac
	fi
	prepare
	printf '\n'
	[ -z "$have_server" ] || review_line "ravnd" "installed $have_server, newest $VERSION"
	[ -z "$have_agent" ] || review_line "ravnd-agent" "installed $have_agent, newest $VERSION"
	printf '\n'
	if [ "${have_server:-$VERSION}" = "$VERSION" ] && [ "${have_agent:-$VERSION}" = "$VERSION" ]; then
		say "  This machine has the newest version. Nothing was changed."
		return
	fi
	if can_ask; then
		ask_yes_no "Install version $VERSION now?" "yes"
		if [ "$REPLY" = no ]; then
			say "  Nothing was changed."
			return
		fi
	elif [ "$ASSUME_YES" = no ]; then
		fail "a newer version is available, and there is no terminal to ask. Run this in a terminal, or give --yes."
	fi
	download SHA256SUMS "Download checksums"
	[ -z "$have_server" ] || [ "$have_server" = "$VERSION" ] || update_one "ravnd_${VERSION}_${os}_${arch}" ravnd
	[ -z "$have_agent" ] || [ "$have_agent" = "$VERSION" ] || update_one "ravnd-agent_${VERSION}_linux_${arch}" ravnd-agent
	say "  Version $VERSION is installed. Data and config are the same as before."
}

install_auditd() {
	command -v auditctl >/dev/null 2>&1 && return 0
	step "Install auditd"
	if command -v apt-get >/dev/null 2>&1; then
		as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -q auditd >/dev/null 2>&1 ||
			fail "could not install auditd with apt-get. Install it by hand, then run this again."
	elif command -v dnf >/dev/null 2>&1; then
		as_root dnf install -y -q audit >/dev/null 2>&1 ||
			fail "could not install audit with dnf. Install it by hand, then run this again."
	else
		fail "auditd is not installed, and this system has no apt-get or dnf. Install auditd, then run this again."
	fi
	ok
}

setup_programs() {
	get_root
	install_auditd
	step "Record program starts"
	bits="b64"
	case "$(uname -m)" in
		armv6l | armv7l | i386 | i686) bits="b32" ;;
	esac
	rule="-a always,exit -F arch=$bits -S execve -k ravnd_exec"
	printf '%s\n' "$rule" | as_root tee "$AUDIT_RULES" >/dev/null
	as_root chmod 0640 "$AUDIT_RULES"
	if command -v augenrules >/dev/null 2>&1; then
		as_root augenrules --load >/dev/null 2>&1 || true
	fi
	if ! as_root auditctl -l 2>/dev/null | grep -q ravnd_exec; then
		as_root auditctl -a always,exit -F "arch=$bits" -S execve -k ravnd_exec >/dev/null 2>&1 || true
	fi
	as_root auditctl -l 2>/dev/null | grep -q ravnd_exec ||
		fail "the audit rule did not load. Look at: sudo auditctl -l"
	as_root install -m 0644 /dev/null "$PROGRAMS_MARK"
	ok "$AUDIT_RULES"
	audit_notes
}

watch_units() {
	cat <<UNIT | as_root tee "$UNIT_DIR/ravnd-watches-boot.service" >/dev/null
[Unit]
Description=ravnd: write the audit watches for password and key files before auditd starts
DefaultDependencies=no
After=local-fs.target
Before=auditd.service audit-rules.service

[Service]
Type=oneshot
ExecStart=$INSTALL_DIR/ravnd-agent -watches -no-load

[Install]
WantedBy=multi-user.target
UNIT
	cat <<UNIT | as_root tee "$UNIT_DIR/ravnd-watches.service" >/dev/null
[Unit]
Description=ravnd: refresh the audit watches for password and key files

[Service]
Type=oneshot
ExecStart=$INSTALL_DIR/ravnd-agent -watches
UNIT
	cat <<UNIT | as_root tee "$UNIT_DIR/ravnd-watches.timer" >/dev/null
[Unit]
Description=ravnd: refresh the audit watches every 5 minutes

[Timer]
OnBootSec=5min
OnUnitActiveSec=5min

[Install]
WantedBy=timers.target
UNIT
	as_root systemctl daemon-reload
	as_root systemctl enable ravnd-watches-boot.service >/dev/null 2>&1
	as_root systemctl enable --now ravnd-watches.timer >/dev/null 2>&1
}

setup_files() {
	get_root
	install_auditd
	step "Watch password and key files"
	if ! as_root test -f "$WATCH_LIST"; then
		printf '%s\n' "# Extra files and folders for ravnd to watch. One full path on each line." \
			"# ravnd reads this file again every 5 minutes." |
			as_root tee "$WATCH_LIST" >/dev/null
		as_root chmod 0644 "$WATCH_LIST"
	fi
	result="$(as_root "$INSTALL_DIR/ravnd-agent" -watches 2>&1)" ||
		fail "the watch rules did not load: $result"
	as_root install -m 0644 /dev/null "$PROGRAMS_MARK"
	ok "$result"
	note "Add your own paths to $WATCH_LIST."
	if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
		watch_units
		note "ravnd checks the watched paths at boot and every 5 minutes, so new accounts and folders are added."
	else
		note "systemd was not found: run this again after you add a path, a user, or a folder such as ~/.aws."
	fi
	audit_notes
}

remove_files_rules() {
	for unit in ravnd-watches.timer ravnd-watches.service ravnd-watches-boot.service; do
		as_root systemctl disable --now "$unit" >/dev/null 2>&1 || true
		as_root rm -f "$UNIT_DIR/$unit"
	done
	command -v systemctl >/dev/null 2>&1 && as_root systemctl daemon-reload >/dev/null 2>&1 || true
	as_root rm -f "$FILES_RULES"
	for key in ravnd_file_read ravnd_file_write ravnd_file_attr; do
		as_root auditctl -D -k "$key" >/dev/null 2>&1 || true
	done
}

remove_programs_rules() {
	as_root rm -f "$AUDIT_RULES"
	as_root auditctl -D -k ravnd_exec >/dev/null 2>&1 || true
}

drop_mark_if_unused() {
	as_root test -f "$FILES_RULES" || as_root test -f "$AUDIT_RULES" || as_root rm -f "$PROGRAMS_MARK"
}

remove_programs() {
	get_root
	step "Stop recording program starts"
	remove_programs_rules
	drop_mark_if_unused
	ok
}

remove_files() {
	get_root
	step "Stop watching password and key files"
	remove_files_rules
	drop_mark_if_unused
	ok
}

remove_watches() {
	[ -f "$UNIT_DIR/ravnd-watches.timer" ] || [ -f "$FILES_RULES" ] || [ -f "$AUDIT_RULES" ] || return 0
	get_root
	step "Remove audit rules and watches"
	remove_files_rules
	remove_programs_rules
	as_root rm -f "$PROGRAMS_MARK"
	ok
}


audit_notes() {
	if as_root auditctl -l 2>/dev/null | grep -q 'never,task'; then
		note "This system has the audit rule '-a never,task', which turns this recording off."
		note "Remove that rule from /etc/audit/rules.d/, then run: sudo augenrules --load"
	fi
	if command -v runuser >/dev/null 2>&1 &&
		! as_root runuser -u "$AGENT_USER" -- test -r /var/log/audit/audit.log 2>/dev/null; then
		note "The agent user '$AGENT_USER' cannot read /var/log/audit/audit.log on this system."
		note "Set 'log_group = $AGENT_USER' in /etc/audit/auditd.conf, then restart auditd."
	fi
}

main() {
	mode="server"
	while [ $# -gt 0 ]; do
		case "$1" in
			-h | --help | help) usage; exit 0 ;;
			server | agent | uninstall | update) mode="$1" ;;
			--programs) WANT_PROGRAMS="yes" ;;
			--files) WANT_FILES="yes" ;;
			--no-programs) NO_PROGRAMS="yes" ;;
			--no-files) NO_FILES="yes" ;;
			--no-service) WANT_SERVICE="no" ;;
			--no-enroll) WANT_ENROLL="no" ;;
			-y | --yes) ASSUME_YES="yes" ;;
			--purge) PURGE="yes" ;;
			--server | --join | --fingerprint | --agent-id | --address | --keep | --features)
				[ $# -ge 2 ] || fail "$1 needs a value. See: install.sh --help"
				case "$1" in
					--server) JOIN_SERVER="$2" ;;
					--join) JOIN_CODE="$2" ;;
					--fingerprint) JOIN_FINGERPRINT="$2" ;;
					--keep) KEEP="$2" ;;
					--features) FEATURES="$2" ;;
					--address) SERVER_HOST="$(clean_address "$2")" || fail "--address must be a host name or an IP address, got: $2" ;;
					*) JOIN_AGENT_ID="$2" ;;
				esac
				shift
				;;
			*) usage >&2; fail "unknown argument: $1" ;;
		esac
		shift
	done
	check_choice_options
	case "$mode" in
		uninstall) uninstall ;;
		update) update ;;
		agent) install_agent ;;
		*) install_server ;;
	esac
}

main "$@"
