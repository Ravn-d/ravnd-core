# Use ravnd next to Grafana, Loki and Prometheus

**Nightly only.** If you already run Grafana, Loki, Prometheus and Alloy, keep them. ravnd adds
what that stack does not do: it reads security log lines into fields (user, source address,
result), checks them with detection rules that are tested on real lines, learns what is normal
(`first_seen` rules), and sends alerts to your Alertmanager.

Alloy sends each log line to Loki as before, and a copy to ravnd. If ravnd stops, Loki still
gets every line.

## 1. Make a token for Alloy

On the ravnd server:

```bash
sudo ravnd agent token create alloy-web01
```

Each Alloy gets its own token. To cut one off, revoke its token with
`sudo ravnd agent token revoke <id>`.

## 2. Give Alloy the server certificate

ravnd uses its own certificate. Copy it to the machine where Alloy runs:

```bash
sudo cat /var/lib/ravnd/tls/cert.pem
```

Save it there as, for example, `/etc/alloy/ravnd-cert.pem`.

## 3. Add ravnd to the Alloy configuration

Add a second `endpoint` to your `loki.write` block. Alloy sends every line to both:

```river
loki.write "default" {
  endpoint {
    url = "http://loki:3100/loki/api/v1/push"
  }
  endpoint {
    url               = "https://ravnd.example.lan:8080/loki/api/v1/push"
    bearer_token_file = "/etc/alloy/ravnd-token"
    tls_config {
      ca_file = "/etc/alloy/ravnd-cert.pem"
    }
  }
}
```

Put the token from step 1 in `/etc/alloy/ravnd-token`. Use the server name that is in the
certificate (the server's host name); if Alloy must use another name, add
`server_name = "<host name of the ravnd server>"` inside `tls_config`.

ravnd recognises each line by its content, so it needs no extra labels. It uses the label
`host` (or `hostname` or `instance`) when a line does not name its host. For hosts that do not
log in UTC, add a label `timezone`, for example `timezone = "Europe/Amsterdam"`.

## 4. Send the alerts to Alertmanager

```bash
sudo ravnd notify add webhook --format alertmanager --url http://alertmanager:9093/api/v2/alerts
```

Each alert arrives with the labels `alertname` (the rule id), `severity`, `source="ravnd"`,
`alert_id` and the fields of the incident such as `host`, `user` or `source_ip`, and with a
`summary` and a `description` that holds the first log lines. Route and silence them like any
other alert. Add `--no-log-lines` to keep log lines out of Alertmanager.

## 5. Optional: counters for Prometheus

```bash
sudo ravnd metrics enable --listen :9469
```

Then add a scrape job to Prometheus:

```yaml
scrape_configs:
  - job_name: ravnd
    static_configs: [{targets: ['ravnd.example.lan:9469']}]
```

| Metric | Labels | Meaning |
|---|---|---|
| `ravnd_alerts_total` | `rule`, `severity` | alerts raised since the server started |
| `ravnd_events_received_total` | `class` | log lines received, by kind: `authentication`, `process`, `file`, ... |
| `ravnd_events_unparsed_total` | | lines that ravnd did not understand |
| `ravnd_ingest_refused_total` | `reason` | refused requests: `token`, `receiver_off`, `bad_payload`, `forbidden` |
| `ravnd_notify_failed_total` | | alert messages that could not be delivered |
| `ravnd_rules_active` | `feature` | rules in use now |

The labels hold no user names, host names or addresses. The metrics port has no token and no
TLS, like most Prometheus targets: open it only to Prometheus, or listen on one address, for
example `--listen 10.0.0.5:9469`. `sudo ravnd metrics disable` turns it off.

## What comes through this way

| Feature | Through Alloy | Note |
|---|---|---|
| `auth` (SSH, sudo, su, account changes) | yes | from `auth.log`, `secure` or the journal |
| `programs` (program runs) | no | auditd writes several records for one program start; only `ravnd-agent` joins them. Install it on hosts where you want this. |
| `files` (password and key files) | no | needs `ravnd-agent --files` on the host |

ravnd keeps the lines it receives in its own small database, so that each alert can show its
evidence. Set a short time with `sudo ravnd retention set 14d`; Loki stays your log store.

The Loki input is part of the agent receiver. `ravnd parts disable receiver` turns it off
together with the agent endpoints. Alloy does not send a refused line again, so lines that
arrive while the receiver is off never reach ravnd (Loki still gets them). When ravnd itself is
down, Alloy retries for a while and ravnd gets the lines after it starts again.
