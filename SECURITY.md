# Security policy

ravnd is a security tool, and it runs with access to your logs. A fault in it can harm the
systems that it watches. Please report security faults in private, so that a fix can be ready
before the fault is public.

## Report a fault

Use GitHub's private reporting:
[Report a vulnerability](https://github.com/Ravn-d/ravnd-core/security/advisories/new).

Do not open a public issue, a pull request or a discussion about the fault.

Give:

- the version (`ravnd --version` or `ravnd-agent -version`);
- what an attacker can do, and what the attacker needs first (network access, a token, a
  local account);
- the steps or the code that show the fault;
- a fix, if you have one.

## What happens next

- The maintainer aims to confirm your report within 7 days.
- The maintainer checks the fault and tells you the result, and the plan for a fix.
- The fix goes into a new release. The advisory is published when the release is out.
- You are named in the advisory, unless you ask not to be.

ravnd is maintained by a small team. These times are aims, not promises.

## Supported versions

| Version | Security fixes |
|---|---|
| The latest release | Yes |
| The `nightly` build | Yes, in the next nightly build |
| Older releases | No. Update to the latest release. |

## What is in scope

- The `ravnd` server and command-line tool
- The `ravnd-agent` Linux agent
- `install.sh` and the dnf and apt packages
- The built-in detection rules, when a rule can be made to miss the attack that it names

Out of scope:

- Faults in Sigma rules that you import. Report them to
  [SigmaHQ](https://github.com/SigmaHQ/sigma).
- A server that runs with `--no-tls`. That option is for local tests only.
- Attacks that need root on the server or on the host that runs the agent.
