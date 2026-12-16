# Install

The [quick start](../README.md#quick-start) covers the usual setup. This page has every other
way to install, update and remove ravnd.

## About the install script

The script finds the latest release, downloads the program for your system (Linux or macOS,
x86-64 or ARM64) and checks its SHA-256 checksum. If the checksum is wrong, it installs
nothing. It puts the program in `/usr/local/bin`. On macOS, and on Linux without systemd,
it installs the program only; see [Run the server by hand](#run-the-server-by-hand).

If you prefer to read a script before you run it:

```bash
curl -fsSLO https://ravnd.ai/install.sh
less install.sh
sh install.sh
```

| Option or variable | Meaning |
|---|---|
| `--yes` | Do not ask. Use the settings that were found or given. This is also what happens when there is no terminal. |
| `--address NAME` | The name or IP address that hosts use to reach the server. |
| `--keep PERIOD` | How long a new server keeps logs, for example `90d`, `1y` or `forever` (default `90d`). |
| `--features LIST` | **Nightly only.** Turn on only these features, for example `auth` or `auth,programs`; the others are turned off (default: all). See [Built-in rules](rules.md#turn-features-and-rules-on-or-off). |
| `--no-service` | Install the server program only. Do not create a service. |
| `--no-enroll` | Do not make a join code for a first host at the end. |
| `agent` | Install the agent only. It does not start until it is connected. |
| `agent --agent-id NAME ...` | Use NAME for this host instead of its host name. |
| `agent --programs`, `agent --files` | Record program starts, or watch password and key files, on this host. The join line from `ravnd agent enroll` already has these flags when the features are on at the server. |
| `agent --no-programs`, `agent --no-files` | **Nightly only.** Stop recording program starts, or stop watching password and key files, on this host. |
| `RAVND_VERSION=0.4.0` | Install one specific version. |
| `RAVND_INSTALL_DIR=DIR` | Install the program somewhere else. |
| `RAVND_PORT=8443` | The port of the server service (default 8080, or the next free port). |

You can also download the files yourself from the
[releases page](https://github.com/Ravn-d/ravnd-core/releases) and check them with
`sha256sum -c SHA256SUMS`.

## Install with dnf or apt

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

## Update

Run this on the server and on each host. It shows the installed version and the newest one,
and it asks before it changes anything. Data and config stay.

```bash
curl -fsSL https://ravnd.ai/install.sh | sh -s update
```

- ravnd never looks for updates by itself. It makes no connection that you did not start.
- Without a terminal the command installs nothing, unless you give `--yes`.
- A machine that runs a nightly build gets the next nightly build. A machine that runs a
  release gets the next release.
- A machine that was installed with dnf or apt gets updates from there, with
  `sudo dnf upgrade` or `sudo apt upgrade`.

## Nightly builds

Each night, the newest code of the `main` branch is built and published as the pre-release
`nightly`, when it passed the gate. It is the place to try new features before a release.
It has no dnf or apt packages, and it can have faults that a release does not have.

```bash
curl -fsSL https://ravnd.ai/install.sh | RAVND_VERSION=nightly sh
curl -fsSL https://ravnd.ai/install.sh | RAVND_VERSION=nightly sudo -E sh -s agent --server URL --join CODE --fingerprint FP
```

A nightly program shows the last release and how far it is from it, for example
`0.4.0-7-g1a2b3c4`: seven changes after 0.4.0.

## Uninstall

```bash
curl -fsSL https://ravnd.ai/install.sh | sh -s uninstall            # programs and services
curl -fsSL https://ravnd.ai/install.sh | sh -s uninstall --purge    # also data, config and service users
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

