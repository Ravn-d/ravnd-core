<p align="center"><img src="assets/ravnd-lattice-logo.png" alt="ravnd" width="380"></p>

<p align="center">
  <a href="https://github.com/Ravn-d/ravnd-core/actions/workflows/ci.yml"><img src="https://github.com/Ravn-d/ravnd-core/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Ravn-d/ravnd-core/releases/latest"><img src="https://img.shields.io/github/v/release/Ravn-d/ravnd-core" alt="Latest release"></a>
  <a href="https://github.com/Ravn-d/ravnd-core/actions/workflows/nightly.yml"><img src="https://github.com/Ravn-d/ravnd-core/actions/workflows/nightly.yml/badge.svg" alt="Nightly"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/Ravn-d/ravnd-core" alt="Go version"></a>
  <a href="https://goreportcard.com/report/github.com/Ravn-d/ravnd-core"><img src="https://goreportcard.com/badge/github.com/Ravn-d/ravnd-core" alt="Go Report Card"></a>
</p>

Self-hosted security log collection and detection for Linux. Agents on your machines send
their authentication logs to a ravnd server that you run on your own hardware. ravnd parses
them, stores them in SQLite, raises alerts on attacks such as SSH brute force, and lets you
search them from the command line or from an AI assistant through MCP. Your logs never leave
your machines.

> **Status: early. The latest release is v0.4.0.** Collection, parsing, storage, search and
> detection rules for logins and for program runs work and are tested against real devices.
> See [Limitations](#limitations). Parts marked **Nightly only** are not in 0.4.0 yet. They
> are in the [nightly build](#nightly-builds) and come with the next release.

## How it works

```
 Linux host                                   your server
┌───────────────────────┐   HTTPS, pinned   ┌──────────────────────────────┐
│ ravnd-agent           │   certificate,    │ ravnd start                  │
│  tails auth.log,      │──────────────────>│  checks the agent token      │
│  /var/log/secure      │   per-agent token │  parses each line            │
│  or journald          │                   │  stores it in SQLite         │
└───────────────────────┘                   └──────────────┬───────────────┘
                                                           │
                                       ravnd search  ──────┤
                                       MCP (AI assistant) ─┘
```

- The agent remembers how far it has read and only moves on after the server accepts a
  batch, so a restart or a network outage does not lose lines. Each line carries its
  position in the log, and the server stores a position only once, so a batch that is sent
  again does not create duplicates. A batch is stored completely or not at all.
- The server makes its own TLS certificate. Each agent pins that certificate's
  fingerprint, so it talks only to your server.
- Each agent has its own token. A token only works for the agent it was issued to, and you
  can revoke it at any time.
- Events get [OCSF](https://ocsf.io) codes (`class_uid`, `status_id`, `severity_id`), for
  example "authentication, failure" for a wrong SSH password.

## Requirements

- The agent runs on Linux (tested on Ubuntu 18.04 on ARM64 and on Fedora on x86-64).
- The server runs on Linux and macOS, and builds for Windows. It is tested on Linux.

## Quick start

Three commands. You need a Linux machine with systemd for the server, and one or more Linux
hosts that send their logs to it. The server can also be a host.

**1. Install the server.**

```bash
curl -fsSL https://raw.githubusercontent.com/Ravn-d/ravnd-core/main/install.sh | sh
```

This installs `ravnd`, makes it a service that starts at every boot, and starts it. It first
shows the settings it found (the port, the address that hosts will use, and so on) and waits:
press Enter to accept them, or `c` to change them. It asks for `sudo`. At the end it prints
the server address, the certificate fingerprint and one line that adds your first host.

**2. Get the line for a host.** The installer printed one. For every other host, or when
that code has expired, run this on the server:

```bash
sudo ravnd agent enroll
```

It prints a line like this one:

```
curl -fsSL https://raw.githubusercontent.com/Ravn-d/ravnd-core/main/install.sh | sudo sh -s agent --server https://server01:8080 --join ABCD-EFGH --fingerprint sha256:...
```

The join code works one time and for 15 minutes. It is not the agent's token: the agent
gets its token from the server when it uses the code.

**3. Run that line on the host.** It installs the agent, connects it to the server, starts
it as a service and waits until the server has received a log line from it. If something is
wrong, for example the host cannot reach the server, it says what.

Then look at the result on the server:

```bash
sudo ravnd agent list      # the hosts and when each one last reported
sudo ravnd alerts list     # what the detection rules found
```

Things to know:

- The line uses the address you chose in the installer, by default the host name of the
  server. If your hosts cannot find the server by that name, change it in the installer, or
  give it for one code: `sudo ravnd agent enroll --url https://192.0.2.10:8080`.
- If port 8080 is in use, the installer takes the next free port and tells you.
- For several hosts with one code: `sudo ravnd agent enroll --uses 10 --expires 1h`.
- A host name that is already enrolled is refused. To set a host up again, use
  `sudo ravnd agent enroll --replace`.
- An installed server keeps its database in `/var/lib/ravnd`, owned by the `ravnd` user.
  Run `ravnd` commands with `sudo` there.
- Open the server port (8080) only to the networks your hosts are on.

### About the install script

The script finds the latest release, downloads the program for your system (Linux or macOS,
x86-64 or ARM64) and checks its SHA-256 checksum. If the checksum is wrong, it installs
nothing. It puts the program in `/usr/local/bin`. On macOS, and on Linux without systemd,
it installs the program only; see [Run the server by hand](#run-the-server-by-hand).

If you prefer to read a script before you run it:

```bash
curl -fsSLO https://raw.githubusercontent.com/Ravn-d/ravnd-core/main/install.sh
less install.sh
sh install.sh
```

| Option or variable | Meaning |
|---|---|
| `--yes` | Do not ask. Use the settings that were found or given. This is also what happens when there is no terminal. |
| `--address NAME` | The name or IP address that hosts use to reach the server. |
| `--keep PERIOD` | How long a new server keeps logs, for example `90d`, `1y` or `forever` (default `90d`). |
| `--no-service` | Install the server program only. Do not create a service. |
| `--no-enroll` | Do not make a join code for a first host at the end. |
| `agent` | Install the agent only. It does not start until it is connected. |
| `agent --agent-id NAME ...` | Use NAME for this host instead of its host name. |
| `RAVND_VERSION=0.4.0` | Install one specific version. |
| `RAVND_INSTALL_DIR=DIR` | Install the program somewhere else. |
| `RAVND_PORT=8443` | The port of the server service (default 8080, or the next free port). |

You can also download the files yourself from the
[releases page](https://github.com/Ravn-d/ravnd-core/releases) and check them with
`sha256sum -c SHA256SUMS`.

### Install with dnf or apt

Packages for Fedora, Debian and Ubuntu are in a signed repository. Use either the packages or
the install script on a machine, not both.

Fedora:

```bash
sudo curl -fsSLo /etc/yum.repos.d/ravnd.repo https://packages.ravnd.ai/ravnd.repo
sudo dnf install ravnd
```

Debian and Ubuntu:

```bash
curl -fsSL https://packages.ravnd.ai/ravnd-packages.asc | sudo gpg --dearmor -o /usr/share/keyrings/ravnd.gpg
echo "deb [signed-by=/usr/share/keyrings/ravnd.gpg] https://packages.ravnd.ai/deb stable main" | sudo tee /etc/apt/sources.list.d/ravnd.list
sudo apt update
sudo apt install ravnd
```

Then start the server and add a host:

```bash
sudo systemctl enable --now ravnd
sudo ravnd agent enroll
```

On a host that sends logs, install `ravnd-agent` the same way, then connect it with the
values that `ravnd agent enroll` printed:

```bash
sudo ravnd-agent -enroll -server URL -join CODE -fingerprint FINGERPRINT
sudo systemctl enable --now ravnd-agent
```

A package never starts a service by itself. Updates come with `sudo dnf upgrade` or
`sudo apt upgrade`. The packages are signed with the key
`1D2A 6B92 766C 2EA3 53C3 7B3D 62D9 6B0D B91C B509`.

### Update

Run this on the server and on each host. It shows the installed version and the newest one,
and it asks before it changes anything. Data and config stay.

```bash
curl -fsSL https://raw.githubusercontent.com/Ravn-d/ravnd-core/main/install.sh | sh -s update
```

- ravnd never looks for updates by itself. It makes no connection that you did not start.
- Without a terminal the command installs nothing, unless you give `--yes`.
- A machine that runs a nightly build gets the next nightly build. A machine that runs a
  release gets the next release.
- A machine that was installed with dnf or apt gets updates from there, with
  `sudo dnf upgrade` or `sudo apt upgrade`.

### Nightly builds

Each night, the newest code of the `main` branch is built and published as the pre-release
`nightly`, when it passed the gate. It is the place to try new features before a release.
It has no dnf or apt packages, and it can have faults that a release does not have.

```bash
curl -fsSL https://raw.githubusercontent.com/Ravn-d/ravnd-core/main/install.sh | RAVND_VERSION=nightly sh
curl -fsSL https://raw.githubusercontent.com/Ravn-d/ravnd-core/main/install.sh | RAVND_VERSION=nightly sudo -E sh -s agent --server URL --join CODE --fingerprint FP
```

A nightly program shows the last release and how far it is from it, for example
`0.4.0-7-g1a2b3c4`: seven changes after 0.4.0.

### Uninstall

```bash
curl -fsSL https://raw.githubusercontent.com/Ravn-d/ravnd-core/main/install.sh | sh -s uninstall            # programs and services
curl -fsSL https://raw.githubusercontent.com/Ravn-d/ravnd-core/main/install.sh | sh -s uninstall --purge    # also data, config and service users
```

## Build from source

You need Go 1.26.12 or later.

```bash
git clone https://github.com/Ravn-d/ravnd-core.git
cd ravnd-core
make build
```

This gives you `bin/ravnd` (the server and command-line tool) and `bin/ravnd-agent`
(the Linux agent for this machine's CPU). To build the agent for a different CPU, for
example a Raspberry Pi or Jetson:

```bash
cd agents/linux
GOOS=linux GOARCH=arm64 go build -o ../../bin/ravnd-agent-arm64 ./cmd
```

## Run the server by hand

The install script does this for you on Linux with systemd. Use these steps on macOS, on a
system without systemd, or with a build from source.

```bash
ravnd init                 # create the database in ./data/ravnd.db
ravnd start                # HTTPS on port 8080
```

On first start, ravnd creates a TLS certificate in `./data/tls/` and prints its
fingerprint. You can print it again at any time:

```bash
ravnd tls fingerprint
```

Useful options:

| Option | Meaning |
|---|---|
| `--db-path PATH` | Where the database lives (default `/var/lib/ravnd/ravnd.db` on an installed server, otherwise `./data/ravnd.db`). The TLS certificate is kept in `tls/` next to it. Use the same value for every command. |
| `--port N` | HTTPS port (default `8080`). |
| `--tls-dir DIR` | Keep the certificate somewhere else. |
| `--no-tls` | Plain HTTP. Agents then send their tokens unencrypted; use this only for local testing. |

Stop the server with Ctrl+C. Open the port only to the networks your agents are on.

## Add an agent

The quick way is `sudo ravnd agent enroll` on the server, which prints one line to run on
the host (see [Quick start](#quick-start)). To check a host at any time, run
`sudo ravnd-agent -check` on it: it asks the server how many lines it has from this host.

### Add an agent by hand

**1. On the server, create a token for the agent.** The agent ID is usually the host name.
The token is printed once; copy it.

```bash
ravnd agent token create web01
```

**2. On the Linux host, write `/etc/ravnd/agent.json`.** Keep it readable by root only,
because it holds the token.

```json
{
  "server_url": "https://ravnd.example.lan:8080",
  "agent_id": "web01",
  "token": "rvd_...",
  "tls_fingerprint": "sha256:..."
}
```

```bash
sudo install -d -m 0750 /etc/ravnd
sudo install -m 0600 agent.json /etc/ravnd/agent.json
```

**3. Install and run the agent.** It needs root (or the `adm` group) to read the logs.

```bash
sudo install -m 0755 ravnd-agent /usr/local/bin/ravnd-agent
sudo ravnd-agent -config /etc/ravnd/agent.json
```

With no `sources` in the config, the agent picks one source on its own: `/var/log/auth.log`,
then `/var/log/secure`, then the systemd journal. It takes the first one that it can read. It starts at the end of the log, so it
sends new lines, not old history.

**4. Check that events arrive.**

```bash
ravnd status
ravnd search '{host="web01"}'
```

### Run the agent as a service

To start the agent at boot, run it as a systemd service with its own user. `install.sh agent`
does these steps for you; without a join code it leaves out the config file and the last two
commands. The unit file
is `agents/linux/ravnd-agent.service`. It works with systemd 237 and later.

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin \
  --groups adm,systemd-journal ravnd-agent
sudo install -d -m 0750 -o root -g ravnd-agent /etc/ravnd
sudo install -m 0640 -o root -g ravnd-agent agent.json /etc/ravnd/agent.json
sudo install -m 0755 ravnd-agent /usr/local/bin/ravnd-agent
sudo install -m 0644 ravnd-agent.service /etc/systemd/system/ravnd-agent.service
sudo systemctl daemon-reload
sudo systemctl enable --now ravnd-agent
systemctl status ravnd-agent
```

The service user can read the logs through the `adm` and `systemd-journal` groups, and only
root and that user can read the config with the token. Do not set `state_dir` in the config:
the service keeps its read position in `/var/lib/ravnd-agent`.

### Agent settings

| Key | Default | Meaning |
|---|---|---|
| `server_url` | required | `https://host:port` of your ravnd server. |
| `token` | required | The token from `ravnd agent token create`. |
| `tls_fingerprint` | none | The server fingerprint, `sha256:<hex>`. Required with ravnd's own certificate; without it the agent only trusts certificates from public authorities. |
| `agent_id` | host name | Must match the ID the token was created for. |
| `state_dir` | `/var/lib/ravnd-agent` | Where the agent remembers its read position. |
| `poll_seconds` | `2` | How often to check for new lines. |
| `batch_size` | `500` | Lines per request. |
| `sources` | automatic | Replace the automatic choice. |
| `extra_sources` | none | Add sources on top of the automatic one. |

A source is `{"kind": "file", "path": "...", "collector": "..."}`, `{"kind": "auditd"}` or
`{"kind": "journald"}`. Add `"from_start": true` to read a file from the beginning the
first time. For example, to also send an nginx access log:

```json
"extra_sources": [
  {"kind": "file", "path": "/var/log/nginx/access.log", "collector": "nginx"}
]
```

### Record program runs

ravnd can record each program that starts on a host: who started it, as which user, and the
full command line. The data comes from the Linux audit system (auditd), which is part of the
kernel on most systems. Eleven of the built-in rules use it (thirteen in the nightly build).

**Nightly only:** the quick way is to add `--programs` to the line that installs the agent, or
to run this on a host that already has the agent. A 0.4.0 agent ignores it; use the steps by
hand below, with the agent config.

```bash
curl -fsSL https://raw.githubusercontent.com/Ravn-d/ravnd-core/main/install.sh | sudo sh -s agent --programs
```

It installs auditd when it is missing, adds one audit rule, and restarts the agent. The agent
then reads the audit log by itself.

To do the same by hand:

**1. Install auditd and tell it to record program starts.**

```bash
sudo apt install auditd                    # Debian and Ubuntu
echo '-a always,exit -F arch=b64 -S execve -k ravnd_exec' | sudo tee /etc/audit/rules.d/ravnd.rules
sudo augenrules --load
sudo auditctl -l                           # shows the rule
```

**2. Tell the agent to read the audit log, and restart it.** Either make the empty file that
`--programs` makes (**nightly only**):

```bash
sudo touch /etc/ravnd/record-programs
sudo systemctl restart ravnd-agent
```

or add the source to the agent config (`/etc/ravnd/agent.json`) and restart the agent:

```json
"extra_sources": [
  {"kind": "auditd"}
]
```

The agent reads `/var/log/audit/audit.log`; give `"path"` for another file. To keep the amount
of data small, the agent joins the audit records of one program start into one line, cuts each
argument after 1024 characters, and leaves out attempts to start a file that does not exist.
When auditd writes only user numbers, the agent adds the user names.

- auditd also writes its log to the disk of the host. `max_log_file` and `num_logs` in
  `/etc/audit/auditd.conf` set how much space it can use.
- On Debian and Ubuntu the `adm` group can read the audit log, and the agent service is in
  that group. On Fedora, RHEL and similar systems only root can read it, and a default rule
  (`-a never,task`) turns the recording of program starts off; see [Limitations](#limitations).
- A command line can contain a password that someone typed as an argument. ravnd stores what
  auditd recorded.

### Manage tokens

```bash
ravnd agent token list            # never shows token values
ravnd agent token revoke <id>     # the agent can no longer send
```

## Search

```bash
ravnd search '{process="sshd"}'
ravnd search '{level="critical"}' --range 7d --limit 50
ravnd search '{user="root"} |= "Failed password"' -o table
```

| Filter | Meaning |
|---|---|
| `{field="value"}` | field equals value |
| `{field!="value"}` | field does not equal value |
| `{field=~"text"}` | field contains text |
| `\|= "text"` | message contains text |

Fields: `level`, `host`, `source`, `msg`, `user`, `user_id`, `ip`, `event_type`,
`risk_score`, `process`. Separate several filters with commas. `--range` takes `1h`, `24h`,
`7d` and so on (default `24h`).

## Detection

ravnd checks every new event against its detection rules and raises an alert when one
matches. `ravnd start` loads the built-in rules; nothing has to be configured.

```bash
ravnd alerts list -o table
ravnd alerts show <alert-id> -o table      # the alert and the log lines that caused it
ravnd alerts ack <alert-id>                # take it out of the open list
```

One incident is one alert. Repeated events of the same kind from the same source join the
alert that is already open, and its event count goes up. A batch that an agent sends again
does not change an alert.

### Get alerts sent to you

By default an alert waits in the list until you look. Add a channel and ravnd sends a
message for each new alert, to a web address or by mail:

```bash
sudo ravnd notify add webhook --format text      # asks for the address; ntfy works like this
sudo ravnd notify add email --to you@example.com --from ravnd@example.com \
    --smtp-host smtp.example.com --smtp-user ravnd@example.com     # asks for the password
sudo ravnd notify test <channel-id>              # send a test message now
sudo ravnd notify list                           # channels, and how many alerts each one got
sudo ravnd notify remove <channel-id>
```

- One incident is one message. Later events of the same incident do not send again.
- A channel gets alerts of severity `medium` and higher. Change that with `--min-severity`.
- Alerts from before a channel was added, and alerts found by `ravnd rules run`, are not sent.
- A message that cannot be delivered is tried again after 1, 5, 15 and 30 minutes.
  `ravnd notify list` shows what is waiting and what failed.
- Messages carry the first log lines of the incident. Use `--no-log-lines` to keep log
  content on the server.
- Webhook formats: `json` (the alert as JSON), `text` (plain text; for
  [ntfy](https://ntfy.sh)), `slack` (for Slack, and for Discord with `/slack` at the end of
  the webhook address).
- A webhook address and a mail password are secrets. ravnd asks for them instead of taking
  them as options, stores them in its database, and never prints them. The running server
  picks up a new channel within a few seconds.

### Built-in rules

| Rule | Severity | Fires when |
|---|---|---|
| `ssh-brute-force` | high | one address fails 5 SSH passwords on one host in 10 minutes |
| `account-added-to-privileged-group` | high | a user is added to a group such as sudo, wheel or docker |
| `service-account-given-login-shell` | high | an account without a login shell gets a real shell |
| `sudo-stops-security-service` | high | sudo stops, disables or masks a logging or security service |
| `account-created-with-login-shell` | medium | a new account that can log in is created |
| `ssh-password-spraying` | medium | one address fails SSH passwords for 3 different user names in 10 minutes |
| `ssh-invalid-user-scan` | medium | one address tries 4 different user names that do not exist in 10 minutes |
| `sudo-not-in-sudoers` | medium | a user who is not in sudoers runs sudo |
| `sudo-password-failures` | medium | sudo gives up after repeated wrong passwords |
| `su-brute-force` | medium | one user gives 3 wrong passwords to `su` in 5 minutes |
| `su-failed` | low | a user gives a wrong password to `su` |

These rules need program runs from auditd (see [Record program runs](#record-program-runs)):

| Rule | Severity | Fires when |
|---|---|---|
| `netcat-runs-a-program` | high | netcat starts with the option that connects a program to the network |
| `shell-connected-to-network` | high | a shell sends its input and output to `/dev/tcp` or `/dev/udp` |
| `program-made-setuid` | high | `chmod` gives a file the setuid or setgid bit |
| `sudoers-file-downloaded` | high | `curl` or `wget` writes a download into the sudoers files |
| `systemctl-stops-security-service` | high | `systemctl` stops, disables or masks a logging, security or scheduling service |
| `python-spawns-a-terminal` | medium | Python opens a terminal with the `pty` module |
| `shell-history-removed` | medium | a shell history file is deleted, emptied or linked to another file |
| `ssh-key-appended` | medium | a shell command adds text to an `authorized_keys` file |
| `sensitive-file-encoded` | medium | `xxd`, `base64` or a similar tool reads a password or key file |
| `download-piped-to-shell` | medium | the output of `curl` or `wget` goes straight into a shell |
| `search-for-setuid-programs` | low | `find` lists setuid or setgid programs |
| `first-program-as-root` | low | **Nightly only.** a program runs as root that never ran as root on this host, after 7 days of learning |
| `first-program-for-user` | low | **Nightly only.** a user runs a program that this user never ran on this host, after 7 days of learning |

```bash
ravnd rules list -o table
```

### Check the history

Rules run when events arrive. To check events that are already stored, for example after
you add a rule:

```bash
ravnd rules run --since 7d
```

An event that a rule has already checked is not counted again, so you can run this more than
one time.

### Write your own rules

A rule is one YAML file. Put your rules in the `rules` folder next to the database; on an
installed server that is `/var/lib/ravnd/rules`. A rule there replaces the built-in rule
that has the same `id`. To use another folder, start the server with `--rules-dir`.

```bash
sudo -u ravnd mkdir -p /var/lib/ravnd/rules
sudo -u ravnd cp my-rule.yaml /var/lib/ravnd/rules/
sudo ravnd rules test            # check every rule against its own example lines
sudo ravnd rules reload          # the running server starts using them, without a restart
```

A reload is all or nothing. The server validates every rule and runs every rule's tests
first. If anything fails, it keeps the rules it had, and `ravnd rules reload` prints what
is wrong. `sudo systemctl reload ravnd` does the same.

```yaml
id: ssh-brute-force
version: 1
title: SSH brute force from one address
severity: high                 # info, low, medium, high or critical
kind: threshold                # match: one event is enough. threshold: count events. first_seen: see below.
match:                         # each field takes one value or a list
  class_uid: 3002              # authentication
  status_id: 2                 # failure
  process: sshd
  message_contains: ["Failed password", "Failed keyboard-interactive"]
not:                           # optional: events to leave out
  parsed:
    role: supporting
group_by: [source_ip, host]    # count separately for each address and host
threshold:
  count: 5
  within: 10m                  # add "distinct: user" to count different user names
tests:
  fires:
    - name: five wrong passwords
      collector: syslog
      lines:
        - "Dec 10 06:06:19 web01 sshd[23078]: Failed password for susie from 203.0.113.72 port 49170 ssh2"
        # four more lines
  silent:
    - name: one mistake and then a login
      collector: syslog
      lines:
        - "Dec 10 06:06:33 web01 sshd[23087]: Failed password for labadmin from 203.0.113.72 port 51358 ssh2"
        - "Dec 10 06:06:33 web01 sshd[23087]: Accepted password for labadmin from 203.0.113.72 port 51358 ssh2"
```

Every rule of your own must have at least one test that fires and one that stays silent, made
of real log lines. ravnd refuses a rule without them, and a misspelled key is an error. Rules
that you import from Sigma are the exception; see [Import Sigma rules](#import-sigma-rules).

Fields you can match on: `class_uid`, `status_id`, `process`, `user`, `host`, `source_ip`,
`command_line`, `message_contains` and `parsed` (the extra fields that the parser finds). You
can group by `agent_id`, `host`, `process`, `source_ip` and `user`.

A text field (`process`, `user`, `host`, `source_ip`, `command_line` and each field in
`parsed`) takes one value or a list, and then the field must be equal to one of them. It can
also take operators:

```yaml
match:
  class_uid: 1007                        # a program was started
  command_line:
    contains_all: ["curl", "| sh"]       # every text must be in the field
  parsed:
    exe:
      startswith: /tmp/                  # the field starts with one of the texts
```

| Operator | The field matches when |
|---|---|
| `equals` | it is equal to one of the texts |
| `contains` | it contains one of the texts |
| `contains_all` | it contains every text |
| `startswith` | it starts with one of the texts |
| `endswith` | it ends with one of the texts |
| `regex` | one of the patterns matches ([RE2 syntax](https://github.com/google/re2/wiki/Syntax)) |
| `ignore_case: true` | makes the other operators of this field ignore upper and lower case |

When a field has more than one operator, all of them must match.

A rule can have more blocks next to `match`. Each block has the same fields as `match`:

```yaml
match:
  class_uid: 1007
all_of:                                  # every block must match
  - parsed:
      exe: {endswith: /rm}
any_of:                                  # at least one block must match
  - command_line: {contains: /var/log}
  - command_line: {contains: /var/spool/mail}
none_of:                                 # no block can match
  - command_line: {startswith: "rm -f /var/log/sysstat/"}
```

### Import Sigma rules

[Sigma](https://github.com/SigmaHQ/sigma) is a public collection of detection rules. ravnd can
convert its rules about program runs on Linux. ravnd does not contain Sigma rules; download
them and give the folder to the import command:

```bash
git clone --depth 1 https://github.com/SigmaHQ/sigma.git
sudo ravnd rules import-sigma sigma/rules/linux/process_creation
sudo ravnd rules reload
```

- The converted rules go to your rules folder as `sigma-<title>.yaml`. Each one has
  `origin: sigma` and the name of its author, and `ravnd rules list` shows the origin.
- An imported rule has no test lines. So the command checks each rule against the events
  that the server already has (the last 7 days; change it with `--since`). A rule that matches
  more than 10 of them is left out, because it would fire on your normal activity. Change the
  limit with `--max-matches`.
- `--dry-run` converts and checks, and writes nothing. `--details` lists every rule that was
  left out and every rule that matches stored events.
- A rule that ravnd cannot convert is left out with the reason. Rules that need the parent of
  a program are in that group: ravnd records the number of the parent process, not its name.
- The rules need program runs; see [Record program runs](#record-program-runs).
- Sigma rules have their own license, the Detection Rule License. Keep the author field when
  you share a converted rule.

### Rules for new values

**Nightly only.** A 0.4.0 server refuses a rule of this kind.

A rule of the kind `first_seen` fires when a value is new. ravnd keeps a list of the values
that it saw for each group. It learns for the time in `learn` after the first event of a host,
and raises no alert in that time. After that, each value that is not in the list raises an
alert one time, and goes into the list.

```yaml
kind: first_seen
match:
  class_uid: 1007
group_by: [host, user]         # for whom the value is new
first_seen:
  field: parsed.exe            # the value: one of the group fields, or parsed.<name>
  learn: 7d                    # also 12h or 0 for no learning time
tests:
  fires:
    - name: a user who only used chmod starts nc
      collector: auditd
      known:                   # lines that ravnd has already learned
        - 'node=web01 type=SYSCALL ... exe="/bin/chmod" ...'
      lines:                   # the lines that must raise the alert
        - 'node=web01 type=SYSCALL ... exe="/bin/nc.openbsd" ...'
```

In a test, the `known` lines are learned without an alert, and the `lines` are judged as if
the learning time is over. `ravnd rules run` learns from the events that are already stored,
in the sequence of their time.

```bash
ravnd rules validate --rules-dir /etc/ravnd/rules   # is every rule well formed?
ravnd rules test --rules-dir /etc/ravnd/rules       # does every rule pass its own tests?
```

## Keep logs for a set time

ravnd keeps every log until you set a period. The install script sets 90 days on a new
server and shows that in its settings, where you can change it.

```bash
sudo ravnd retention show          # the period, the database size, its growth, free disk space
sudo ravnd retention set 90d       # also 12w, 1y, or forever
sudo ravnd retention run           # delete what is too old now, without waiting
```

- With a period, the running server deletes older logs at start and then every hour.
- The age of a log counts from when ravnd stored it, not from the time written in the log.
  A host with a wrong clock cannot make its logs look old.
- Alerts are kept. An alert whose log lines were deleted still shows what happened, when
  and where; `ravnd alerts show` says that its lines are no longer stored.
- Deleting logs does not make the database file smaller. The space is used again for new
  logs.
- An update never deletes logs by itself: a server that had no period keeps everything
  until you set one.

## Use with an AI assistant (MCP)

```bash
ravnd mcp setup
```

This finds Claude Desktop or Claude Code and adds ravnd as an MCP server. The assistant can
then search and summarize your logs and explain alerts, on your machine. The MCP server is
read-only by default. Tools: `search_logs`, `get_alerts`, `get_log_stats`, `get_error_rate`,
`get_top_sources`, `get_severity_trend`, `scan_pii`.

## What ravnd understands

- Syslog (RFC 3164 and RFC 5424) and journald, with these programs: `sshd`, `sudo`, `su` and
  their PAM lines, and the account tools `useradd`, `usermod`, `userdel`, `gpasswd` and
  `chpasswd`
- nginx access logs
- Suricata EVE JSON
- auditd records of program starts (`execve`), with the user, the login user and the full
  command line

Lines it does not recognize are still stored and searchable, with `class_uid` 0.

## Privacy

Logs stay in your SQLite database. ravnd has no telemetry, no license checks and no account
sign-in. The only outside connections it makes are the ones you set up yourself with
`ravnd notify`, to the web address or mail server you name.

## Limitations

- Detection has 22 rules in 0.4.0: SSH, sudo, su and account changes from the login log, and
  reverse shells, setuid changes, persistence and hidden traces from program runs. The
  nightly build adds two rules for first-time programs.
- The two first-time rules are new. A software update starts programs that are new for a
  host, so these rules can fire after an update. Their severity is low for that reason.
- Program runs need auditd. The setup by hand is tested on Ubuntu 18.04 (ARM64); the
  `--programs` option of the install script is new and needs a nightly agent. On Fedora, RHEL and
  similar systems you must remove the default `-a never,task` audit rule and let the agent
  read `/var/log/audit/audit.log`, which only root can read there; ravnd does not do this
  for you yet.
- A rule about program runs sees the arguments of a program. It does not see commands that
  a shell runs by itself, such as `history -c`, or values in the environment.
- The account rules read the log lines of the shadow tools on Debian and Ubuntu. Other
  systems can write these lines differently.
- Many session bookkeeping lines (`session opened`, `New session`) are stored but not yet
  classified.
- The agent runs on Linux only.
- The server is tested on Linux only.

## Development

```bash
make check     # gofmt, go vet, golangci-lint, tests with -race, govulncheck
```

`make check` needs [golangci-lint](https://golangci-lint.run) v2.15.0 and
[govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck). CI runs the same
target. Parser tests use real log lines from real devices in `tests/realdata/testdata/`.

### Releases

A release is a git tag on `main`. The tag starts the release workflow, which runs the gate,
builds the programs and the packages, signs them, and publishes them. The install script and
the dnf and apt repositories then give the new version.

| Number | Changes when | Example |
|---|---|---|
| the middle one | the release has a new feature, or a change that a user must know | `0.3.0` to `0.4.0` |
| the last one | the release only corrects faults | `0.4.0` to `0.4.1` |
| the first one | stays `0` until the rule format, the agent protocol and the database are stable | |

The rules:

- A release is made from `main`, after CI passed there.
- The README names the new version before the tag is made.
- A release is made from code that ran on a real device from a nightly build first. Do not
  make a release for each change.
- A version tag is never moved and never used again. A faulty release gets a new release that
  corrects it. The tag `nightly` is the one exception: it moves each night to the newest build.

```bash
make tag TAG=0.4.0          # checks the rules above, then makes the tag v0.4.0 on your machine
git push origin v0.4.0      # starts the release; use the name of your remote
```

A build from source shows the last tag and how far it is from it, for example
`0.4.0-3-g1a2b3c4`.

## Contributing

Contributions are welcome: code, parsers, detection rules and real log lines. Read
[CONTRIBUTING.md](CONTRIBUTING.md) first. Report a security fault in private, as
[SECURITY.md](SECURITY.md) explains; do not open a public issue for it. Everyone who takes part
follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

ravnd is licensed under the [Apache License 2.0](LICENSE). This includes the server, the
Linux agent and the built-in rules. Versions 0.4.0 and older were released under the
GNU AGPL-3.0, except the agent.

Rules that you import from Sigma keep their own license, the
[Detection Rule License](https://github.com/SigmaHQ/Detection-Rule-License).
