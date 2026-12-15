# Import Sigma rules


[Sigma](https://github.com/SigmaHQ/sigma) is a public collection of detection rules. ravnd can
convert its rules about program runs on Linux. ravnd does not contain Sigma rules; download
them and give the folder to the import command:

```bash
git clone --depth 1 https://github.com/SigmaHQ/sigma.git
sudo ravnd rules import-sigma sigma/rules/linux/process_creation
sudo ravnd rules reload
```

- The converted rules go to your rules folder as `sigma-<title>.yaml`. Each one has
  `origin: sigma` and the name of its author, and `ravnd rules list` shows the origin.
- An imported rule has no test lines. So the command checks each rule against the events
  that the server already has (the last 7 days; change it with `--since`). A rule that matches
  more than 10 of them is left out, because it would fire on your normal activity. Change the
  limit with `--max-matches`.
- `--dry-run` converts and checks, and writes nothing. `--details` lists every rule that was
  left out and every rule that matches stored events.
- A rule that ravnd cannot convert is left out with the reason. Rules that need the parent of
  a program are in that group: ravnd records the number of the parent process, not its name.
- The rules need program runs; see [Record program runs](program-runs.md).
- Sigma rules have their own license, the Detection Rule License. Keep the author field when
  you share a converted rule.

