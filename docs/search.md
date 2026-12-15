# Search


```bash
ravnd search '{process="sshd"}'
ravnd search '{level="critical"}' --range 7d --limit 50
ravnd search '{user="root"} |= "Failed password"' -o table
```

| Filter | Meaning |
|---|---|
| `{field="value"}` | field equals value |
| `{field!="value"}` | field does not equal value |
| `{field=~"text"}` | field contains text |
| `\|= "text"` | message contains text |

Fields: `level`, `host`, `source`, `msg`, `user`, `user_id`, `ip`, `event_type`,
`risk_score`, `process`. Separate several filters with commas. `--range` takes `1h`, `24h`,
`7d` and so on (default `24h`).

