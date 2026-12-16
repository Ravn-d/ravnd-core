# Agents


The quick way is `sudo ravnd agent enroll` on the server, which prints one line to run on
the host (see the [quick start](../README.md#quick-start)). To check a host at any time, run
`sudo ravnd-agent -check` on it: it asks the server how many lines it has from this host.

## Add an agent by hand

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

## Run the agent as a service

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

## Agent settings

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


## Manage tokens

```bash
ravnd agent token list            # never shows token values
ravnd agent token revoke <id>     # the agent can no longer send
```


## Turn the agent receiver off

**Nightly only.** The receiver is the part of the server that agents enroll with and send logs
to. Turn it off when no ravnd agent sends to this server, for example when the server only gets
logs from your own stack:

```bash
sudo ravnd parts list -o table
sudo ravnd parts disable receiver
sudo ravnd parts enable receiver
```

A running server uses the change at once. While the receiver is off, agents are refused with
status 403. They keep their lines and send them again when the receiver is on, so nothing is
lost. `/health` stays on. The choice is part of `ravnd features export` and `import`.
