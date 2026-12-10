#!/bin/sh
set -eu

REPO="Ravn-d/ravnd-core"
BASE_URL="${RAVND_BASE_URL:-https://github.com/$REPO/releases}"
INSTALL_DIR="${RAVND_INSTALL_DIR:-/usr/local/bin}"
VERSION="${RAVND_VERSION:-}"
AGENT_USER="ravnd-agent"
START_STEP=""
CONFIG_DIR="/etc/ravnd"
UNIT_DIR="/etc/systemd/system"

say() { printf '%s\n' "$*"; }
fail() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

usage() {
	cat <<'EOF'
Install ravnd from the latest GitHub release.

Usage:
  install.sh            Install the ravnd server and command-line tool.
  install.sh agent      Install the Linux agent, its user and its systemd unit.
  install.sh --help     Show this text.

Settings (environment variables):
  RAVND_VERSION       Install this version, for example 0.1.0. Default: the latest release.
  RAVND_INSTALL_DIR   Where to put the program. Default: /usr/local/bin.

The script checks the SHA-256 checksum of every file before it installs anything.
EOF
}

need() {
	command -v "$1" >/dev/null 2>&1 || fail "'$1' is not installed. Install it and run the script again."
}

as_root() {
	if [ "$(id -u)" -eq 0 ]; then
		"$@"
	elif command -v sudo >/dev/null 2>&1; then
		sudo "$@"
	else
		fail "this step needs root. Run the script as root, or install sudo."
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

fetch() {
	curl -fsSL -o "$WORK/$1" "$BASE_URL/download/v$VERSION/$1" ||
		fail "could not download $1 for version $VERSION"
}

verify() {
	want="$(awk -v f="$1" '$2 == f { print $1 }' "$WORK/SHA256SUMS")"
	[ -n "$want" ] || fail "SHA256SUMS of version $VERSION has no entry for $1"
	got="$(sha256_of "$WORK/$1")"
	[ "$got" = "$want" ] || fail "checksum of $1 is wrong. Expected $want, got $got. Nothing was installed."
}

fetch_verified() {
	fetch "$1"
	verify "$1"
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
		install -d -m 0755 "$INSTALL_DIR"
		install -m 0755 "$WORK/$1" "$INSTALL_DIR/$2"
	else
		as_root install -d -m 0755 "$INSTALL_DIR"
		as_root install -m 0755 "$WORK/$1" "$INSTALL_DIR/$2"
	fi
	say "Installed $INSTALL_DIR/$2 (version $VERSION)."
}

install_server() {
	os="$(detect_os)"
	arch="$(detect_arch)"
	asset="ravnd_${VERSION}_${os}_${arch}"
	say "Downloading ravnd $VERSION for $os/$arch ..."
	fetch SHA256SUMS
	fetch_verified "$asset"
	install_program "$asset" ravnd
	cat <<EOF

Next steps:
  ravnd init                      make the database in ./data/ravnd.db
  ravnd start                     start the server (HTTPS on port 8080)
  ravnd agent token create NAME   make a token for each agent

Documentation: https://github.com/$REPO#readme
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
	if id "$AGENT_USER" >/dev/null 2>&1; then
		say "User $AGENT_USER already exists."
		return
	fi
	groups="$(agent_groups)"
	if [ -n "$groups" ]; then
		as_root useradd --system --no-create-home --shell /usr/sbin/nologin --groups "$groups" "$AGENT_USER"
	else
		as_root useradd --system --no-create-home --shell /usr/sbin/nologin "$AGENT_USER"
	fi
	say "Created user $AGENT_USER${groups:+ in groups $groups}."
}

install_unit() {
	if ! command -v systemctl >/dev/null 2>&1 || [ ! -d "$UNIT_DIR" ]; then
		say "systemd was not found, so no service was installed."
		START_STEP="sudo -u $AGENT_USER $INSTALL_DIR/ravnd-agent -config $CONFIG_DIR/agent.json"
		return
	fi
	START_STEP="sudo systemctl enable --now ravnd-agent && systemctl status ravnd-agent"
	as_root install -m 0644 "$WORK/ravnd-agent.service" "$UNIT_DIR/ravnd-agent.service"
	as_root systemctl daemon-reload
	say "Installed $UNIT_DIR/ravnd-agent.service. The service is not started yet."
}

install_agent() {
	[ "$(detect_os)" = linux ] || fail "the agent runs on Linux only."
	need useradd
	arch="$(detect_arch)"
	asset="ravnd-agent_${VERSION}_linux_${arch}"
	say "Downloading ravnd-agent $VERSION for linux/$arch ..."
	fetch SHA256SUMS
	fetch_verified "$asset"
	fetch_verified ravnd-agent.service
	install_program "$asset" ravnd-agent
	create_agent_user
	as_root install -d -m 0750 -o root -g "$AGENT_USER" "$CONFIG_DIR"
	install_unit
	cat <<EOF

Next steps:
  1. On the ravnd server, make a token and read the fingerprint:
       ravnd agent token create $(hostname 2>/dev/null || echo NAME)
       ravnd tls fingerprint
  2. Write $CONFIG_DIR/agent.json on this machine:
       {
         "server_url": "https://YOUR-SERVER:8080",
         "token": "rvd_...",
         "tls_fingerprint": "sha256:..."
       }
     Then protect it:
       sudo chown root:$AGENT_USER $CONFIG_DIR/agent.json
       sudo chmod 0640 $CONFIG_DIR/agent.json
  3. Start the agent:
       $START_STEP

Documentation: https://github.com/$REPO#add-an-agent
EOF
}

main() {
	mode="${1:-server}"
	case "$mode" in
		-h | --help | help) usage; exit 0 ;;
		server | agent) ;;
		*) usage >&2; fail "unknown argument: $mode" ;;
	esac
	need curl
	need awk
	need install
	[ -n "$VERSION" ] || VERSION="$(latest_version)"
	VERSION="${VERSION#v}"
	WORK="$(mktemp -d)"
	trap 'rm -rf "$WORK"' EXIT
	if [ "$mode" = agent ]; then
		install_agent
	else
		install_server
	fi
}

main "$@"
