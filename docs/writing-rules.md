# Write your own rules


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
feature: auth                  # optional: auth, programs or files; empty means always on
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
that you import from Sigma are the exception; see [Import Sigma rules](sigma.md).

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


## Rules for new values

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

