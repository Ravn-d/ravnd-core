# Alerts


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


## Get alerts sent to you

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
  the webhook address), `alertmanager` (for Prometheus Alertmanager; the address ends with
  `/api/v2/alerts`; see [Next to Grafana, Loki and Prometheus](grafana-stack.md)).
- A webhook address and a mail password are secrets. ravnd asks for them instead of taking
  them as options, stores them in its database, and never prints them. The running server
  picks up a new channel within a few seconds.

