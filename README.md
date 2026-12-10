![ravnd](assets/ravnd-logo.png)

# ravnd

Self-hosted security log collection and detection for Linux. Agents on your machines send
their authentication logs to a ravnd server that you run on your own hardware. ravnd parses
them, stores them in SQLite, raises alerts on attacks such as SSH brute force, and lets you
search them from the command line or from an AI assistant through MCP. Your logs never leave
your machines.

> **Status: early (v0.1).** Collection, parsing, storage, search and a first set of detection
> rules work and are tested against real devices. See [Limitations](#limitations).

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

- Go 1.26.12 or later to build.
- The agent runs on Linux (tested on Ubuntu 18.04 on ARM64).
- The server builds for Linux, macOS and Windows. It is tested on Linux.

## Build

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

## Run the server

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
| `--db-path PATH` | Where the database lives (default `./data/ravnd.db`). The TLS certificate is kept in `tls/` next to it. Use the same value for every command. |
| `--port N` | HTTPS port (default `8080`). |
| `--tls-dir DIR` | Keep the certificate somewhere else. |
| `--no-tls` | Plain HTTP. Agents then send their tokens unencrypted; use this only for local testing. |

Stop the server with Ctrl+C. Open the port only to the networks your agents are on.

## Add an agent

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
then `/var/log/secure`, then the systemd journal. It starts at the end of the log, so it
sends new lines, not old history.

**4. Check that events arrive.**

```bash
ravnd status
ravnd search '{host="web01"}'
```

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

A source is `{"kind": "file", "path": "...", "collector": "..."}` or
`{"kind": "journald"}`. Add `"from_start": true` to read a file from the beginning the
first time. For example, to also send an nginx access log:

```json
"extra_sources": [
  {"kind": "file", "path": "/var/log/nginx/access.log", "collector": "nginx"}
]
```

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

### Built-in rules

| Rule | Severity | Fires when |
|---|---|---|
| `ssh-brute-force` | high | one address fails 5 SSH passwords on one host in 10 minutes |
| `ssh-password-spraying` | medium | one address fails SSH passwords for 3 different user names in 10 minutes |
| `ssh-invalid-user-scan` | medium | one address tries 4 different user names that do not exist in 10 minutes |
| `sudo-not-in-sudoers` | medium | a user who is not in sudoers runs sudo |
| `sudo-password-failures` | medium | sudo gives up after repeated wrong passwords |
| `su-brute-force` | medium | one user gives 3 wrong passwords to `su` in 5 minutes |
| `su-failed` | low | a user gives a wrong password to `su` |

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

A rule is one YAML file. Put your rules in a directory and give it to the server. A rule in
that directory replaces the built-in rule that has the same `id`.

```bash
ravnd start --rules-dir /etc/ravnd/rules
```

```yaml
id: ssh-brute-force
version: 1
title: SSH brute force from one address
severity: high                 # info, low, medium, high or critical
kind: threshold                # match: one event is enough. threshold: count events.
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

Fields you can match on: `class_uid`, `status_id`, `process`, `user`, `host`, `source_ip`,
`message_contains` and `parsed` (the extra fields that the parser finds). You can group by
`agent_id`, `host`, `process`, `source_ip` and `user`.

Every rule must have at least one test that fires and one that stays silent, made of real
log lines. ravnd refuses a rule without them, and a misspelled key is an error.

```bash
ravnd rules validate --rules-dir /etc/ravnd/rules   # is every rule well formed?
ravnd rules test --rules-dir /etc/ravnd/rules       # does every rule pass its own tests?
```

## Use with an AI assistant (MCP)

```bash
ravnd mcp setup
```

This finds Claude Desktop or Claude Code and adds ravnd as an MCP server. The assistant can
then search and summarize your logs and explain alerts, on your machine. The MCP server is
read-only by default. Tools: `search_logs`, `get_alerts`, `get_log_stats`, `get_error_rate`,
`get_top_sources`, `get_severity_trend`, `scan_pii`.

## What ravnd understands

- Syslog (RFC 3164 and RFC 5424) and journald, with programs such as `sshd`, `sudo`, `su`,
  PAM and `systemd-logind`
- nginx access logs
- Suricata EVE JSON

Lines it does not recognize are still stored and searchable, with `class_uid` 0.

## Privacy

Logs stay in your SQLite database. ravnd makes no outside connections: no telemetry, no
license checks, no account sign-in.

## Limitations

- Detection has seven rules for SSH, sudo and su. There are no rules yet for account changes,
  and alerts are not sent anywhere: you read them with `ravnd alerts` or through MCP.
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

## License

ravnd is licensed under the [GNU AGPL-3.0](LICENSE). The Linux agent (`agents/linux`) and the
packages it uses (`internal/tlscert`, `internal/closer`) are licensed under the
[Apache License 2.0](agents/linux/LICENSE).
