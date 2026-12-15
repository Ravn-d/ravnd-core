# Record program runs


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
  (`-a never,task`) turns the recording of program starts off; see [Limitations](../README.md#limitations).
- A command line can contain a password that someone typed as an argument. ravnd stores what
  auditd recorded.

