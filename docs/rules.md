# Built-in rules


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

These rules need program runs from auditd (see [Record program runs](program-runs.md)):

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

## Check the history

Rules run when events arrive. To check events that are already stored, for example after
you add a rule:

```bash
ravnd rules run --since 7d
```

An event that a rule has already checked is not counted again, so you can run this more than
one time.

