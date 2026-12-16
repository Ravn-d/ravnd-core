# Built-in rules

The built-in rules are grouped into three features, by the data they need: `auth`, `programs`
and `files`. Every feature is on by default. See [Turn features and rules on or off](#turn-features-and-rules-on-or-off).

Feature `auth`, from the login log:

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

Feature `programs`, from program runs in auditd (see [Record program runs](program-runs.md)):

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

Feature `files`, from key-file watches (`install.sh agent --files`; **nightly only**):

| Rule | Severity | Fires when |
|---|---|---|
| `credential-file-read` | medium | a program that does not normally use a password or key file reads one, for example an AI agent reading `~/.ssh` with its own file tool |
| `first-credential-file-reader` | low | a program reads a watched file of a user for the first time, after 7 days of learning |

```bash
ravnd rules list -o table
```

## Turn features and rules on or off

**Nightly only.** Turn off a whole feature, or one rule inside a feature that stays on:

```bash
sudo ravnd features list -o table
sudo ravnd features disable programs
sudo ravnd rules disable su-failed
sudo ravnd features enable programs
sudo ravnd rules enable su-failed
```

A running server uses the change at once, without a restart. A feature or rule that is off
makes no alerts. What a `first_seen` rule has learned is kept, so it does not learn again
when you turn it back on. Turning a feature off does not change what the agents collect;
change collection with `install.sh`.

The choices live in the database. To keep them in git or set them with a configuration tool,
export them to YAML and import them on another server. Import replaces all choices: a feature
that the file does not name is on.

```bash
sudo ravnd features export > ravnd-features.yaml
sudo ravnd features import ravnd-features.yaml
```

```yaml
features:
  auth: "on"
  files: "on"
  programs: "off"
rules:
  su-failed: "off"
```

The export also holds the server parts (see [Agents](agents.md#turn-the-agent-receiver-off)):

```yaml
parts:
  receiver: "on"
```

Your own rules can name a feature with a `feature:` line. A rule without one is always on,
unless you turn it off by its id.

## Check the history

Rules run when events arrive. To check events that are already stored, for example after
you add a rule:

```bash
ravnd rules run --since 7d
```

An event that a rule has already checked is not counted again, so you can run this more than
one time.

