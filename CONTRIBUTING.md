# Contributing to ravnd

Thank you for your interest in ravnd. This file tells you how to report a problem, how to
propose a change, and what a change must do before it can be merged.

Everyone who takes part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Ways to help

- **Report a bug.** Open an issue with the bug form. Give the version (`ravnd --version` or
  `ravnd-agent -version`), the operating system, and the steps that cause the problem.
- **Send real log lines.** ravnd is tested with lines from real devices. A line that ravnd does
  not parse, or parses wrongly, is a useful report. Remove private data first; see
  [Log lines and private data](#log-lines-and-private-data).
- **Propose a detection rule.** Open an issue with the rule form, or send the rule as a pull
  request. See [Detection rules](#detection-rules).
- **Change the code.** For a large change, open an issue first, so that we can agree on the
  approach before you write it.

A security fault is not a normal bug. Do not open a public issue for it. Follow
[SECURITY.md](SECURITY.md).

## Set up

You need:

- Go 1.26.12 or later
- [golangci-lint](https://golangci-lint.run) v2.15.0
- [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck)

```bash
go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
go install golang.org/x/vuln/cmd/govulncheck@latest
git clone https://github.com/Ravn-d/ravnd-core.git
cd ravnd-core
make build
make check
```

The repository has two Go modules: the server at the root, and the agent in `agents/linux`.
`make check` runs both.

## The gate

`make check` must pass before a pull request can be merged. CI runs the same target, and a
secret scan with gitleaks. `make check` runs:

- `gofmt`
- `go vet` and `golangci-lint` with `.golangci.yml`
- `go test -race`
- `govulncheck`

The lint settings set these rules for the code:

- No `panic`, `log.Fatal`, `log.Panic` or `fmt.Print`. Only a `main.go` can call `os.Exit`.
  Return errors instead.
- A function has 80 lines at most.
- The cognitive complexity of a function is less than 15. Split a function that is too
  complex.
- Every error is checked. An error from another package is wrapped with context.
- A `switch` on an enum covers every value, or has a `default`.
- A `//nolint` needs the name of the linter and a reason. Fix the code when you can; do not
  turn a linter off to make the gate pass.

## Log lines and private data

Parser tests use real log lines in `tests/realdata/testdata/`. Each file holds one line and the
fields that ravnd must find in it:

```json
{
  "collector": "syslog",
  "path": "/var/log/auth.log",
  "agent_id": "agent-web01",
  "sent_at": "2026-12-07T10:01:03Z",
  "line": "Dec  7 10:01:02 web01 sshd[1234]: Failed password for root from 203.0.113.7 port 52144 ssh2",
  "expect": {
    "class_uid": "3002",
    "status_id": "2",
    "username": "root",
    "source_ip": "203.0.113.7"
  }
}
```

A line must come from a real system. Do not invent a line, and do not change its format. Before
you send it, replace the private parts:

- IP addresses: use the documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`
  and `2001:db8::/32`.
- Host names: use names such as `web01` or `server01`, or the domain `ravnd.example`.
- User names, keys, tokens, passwords and paths that name a person or a company.

Keep everything else exactly as the system wrote it: the spaces, the time format and the order
of the fields.

## Detection rules

The built-in rules are in `rules/`, one YAML file for each rule. The README explains the format
in [Write your own rules](docs/writing-rules.md).

A new rule must:

- have at least one test that fires and one test that stays silent;
- use real log lines in its tests, with the private parts replaced as above;
- have a silent test that is close to the attack: normal activity that looks like it, for
  example an administrator who mistypes a password once;
- pass `ravnd rules test --rules-dir rules`;
- give its `severity` the lowest value that fits.

Say in the pull request where the lines come from, for example "Ubuntu 22.04, OpenSSH 8.9", and
how you made the attack.

## Pull requests

- Make one change in each pull request. A fix and a refactor are two pull requests.
- Make small commits, each with one purpose. Each commit should build.
- Write the commit subject as a command, for example `Add a parser for dnf history` or
  `Fix the port of IPv6 addresses in sshd lines`.
- Add a test for a change in behavior. For a parser, add a real line to
  `tests/realdata/testdata/`.
- Update the README when a user can see the change: a command, an option, a rule or a limit.
- Do not add telemetry, license checks or any connection that the user did not set up. ravnd
  makes no outside connection by itself, and logs stay on the user's machines.

A maintainer reviews each pull request. A review can ask for changes; that is normal.

## Releases (for maintainers)

A release is a git tag on `main`. The tag starts the release workflow, which runs the gate,
builds the programs and the packages, signs them, and publishes them. The install script and
the dnf and apt repositories then give the new version.

| Number | Changes when | Example |
|---|---|---|
| the middle one | the release has a new feature, or a change that a user must know | `0.3.0` to `0.4.0` |
| the last one | the release only corrects faults | `0.4.0` to `0.4.1` |
| the first one | stays `0` until the rule format, the agent protocol and the database are stable | |

The rules:

- A release is made from `main`, after CI passed there.
- The README names the new version before the tag is made.
- A release is made from code that ran on a real device from a nightly build first. Do not
  make a release for each change.
- A version tag is never moved and never used again. A faulty release gets a new release that
  corrects it. The tag `nightly` is the one exception: it moves each night to the newest build.

```bash
make tag TAG=0.4.0          # checks the rules above, then makes the tag v0.4.0 on your machine
git push origin v0.4.0      # starts the release; use the name of your remote
```

A build from source shows the last tag and how far it is from it, for example
`0.4.0-3-g1a2b3c4`.

## License of contributions

ravnd is licensed under the [Apache License 2.0](LICENSE). When you send a contribution, you
license it under the same terms, as section 5 of the license says. Send only work that you
have the right to give.
