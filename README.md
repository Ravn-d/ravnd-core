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
> are in the [nightly build](docs/install.md#nightly-builds) and come with the next release.

## What makes ravnd different

- **Every rule proves itself.** A rule carries real log lines that must raise an alert and
  real lines that must stay silent. ravnd refuses a rule whose tests fail, and it runs them
  again at every reload.
- **Sigma rules without the noise.** ravnd converts Sigma rules for Linux program runs and
  checks each one against the logs that you already have. A rule that would fire on your
  normal activity is left out.
- **It learns what is normal.** A `first_seen` rule learns for 7 days which programs each
  user runs on each host. After that, it alerts on a program that is new. (**Nightly only**)
- **One program start is one line.** The agent joins the audit records of each program start
  into one line, with the user, the login user and the full command line.
- **Your logs stay on your machines.** No cloud, no telemetry, no account.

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


For the install options, packages for dnf and apt, updates, nightly builds and a build from
source, see [Install](docs/install.md).

## Documentation

| Set up | Use | Detection |
|---|---|---|
| [Install](docs/install.md) | [Search](docs/search.md) | [Built-in rules](docs/rules.md) |
| [Agents](docs/agents.md) | [Alerts](docs/alerts.md) | [Write your own rules](docs/writing-rules.md) |
| [Record program runs](docs/program-runs.md) | [Keep logs for a set time](docs/retention.md) | [Import Sigma rules](docs/sigma.md) |
| | [Use with an AI assistant (MCP)](docs/mcp.md) | |

All pages are listed in [docs/](docs/README.md).

## Built-in rules

ravnd starts with its rules loaded; nothing has to be configured.

- **From the login log:** SSH brute force, password spraying and user scans; sudo and `su`
  failures; accounts that are created, given a shell or added to a privileged group; sudo
  that stops a security service.
- **From program runs:** reverse shells, Python that opens a terminal, setuid changes and
  searches for setuid programs, downloads piped into a shell or written into the sudoers
  files, SSH keys added, shell history removed, key files encoded, `systemctl` that stops a
  security service, and programs that run for the first time (**Nightly only**).

The full list, with the severity of each rule, is in [Built-in rules](docs/rules.md).

## What ravnd understands

- Syslog (RFC 3164, RFC 5424, and the high-precision format of rsyslog that Debian 12 and
  Ubuntu 23.04 and later write) and journald, with these programs: `sshd`, `sudo`, `su` and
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


## Contributing

Contributions are welcome: code, parsers, detection rules and real log lines. Read
[CONTRIBUTING.md](CONTRIBUTING.md) first. It explains the build, the `make check` gate and the
release process. Report a security fault in private, as [SECURITY.md](SECURITY.md) explains; do
not open a public issue for it. Everyone who takes part follows the
[Code of Conduct](CODE_OF_CONDUCT.md).

## License

ravnd is licensed under the [Apache License 2.0](LICENSE). This includes the server, the
Linux agent and the built-in rules. Versions 0.4.0 and older were released under the
GNU AGPL-3.0, except the agent.

Rules that you import from Sigma keep their own license, the
[Detection Rule License](https://github.com/SigmaHQ/Detection-Rule-License).
