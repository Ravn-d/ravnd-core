# ravnd documentation

Start with the [quick start](../README.md#quick-start) in the main README. These pages explain
each part in full.

## Set up

| Page | What it covers |
|---|---|
| [Install](install.md) | The install script and its options, dnf and apt packages, updates, nightly builds, uninstall, build from source, run the server by hand |
| [Agents](agents.md) | Add an agent by hand, run it as a service, agent settings, tokens |
| [Record program runs](program-runs.md) | Set up auditd so that ravnd sees each program that starts |
| [Next to Grafana, Loki and Prometheus](grafana-stack.md) | Send a copy of the lines from Alloy to ravnd, and ravnd alerts to Alertmanager |

## Use

| Page | What it covers |
|---|---|
| [Search](search.md) | Search stored logs from the command line |
| [Alerts](alerts.md) | See, acknowledge and receive alerts by webhook or mail |
| [Keep logs for a set time](retention.md) | Set how long ravnd keeps logs |
| [Use with an AI assistant (MCP)](mcp.md) | Connect ravnd to Claude Desktop or Claude Code |

## Detection

| Page | What it covers |
|---|---|
| [Built-in rules](rules.md) | Every built-in rule, and how to check stored logs again |
| [Write your own rules](writing-rules.md) | The rule format, operators, blocks, tests and `first_seen` rules |
| [Import Sigma rules](sigma.md) | Convert Sigma rules and leave out the noisy ones |
