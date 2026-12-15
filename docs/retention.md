# Keep logs for a set time


ravnd keeps every log until you set a period. The install script sets 90 days on a new
server and shows that in its settings, where you can change it.

```bash
sudo ravnd retention show          # the period, the database size, its growth, free disk space
sudo ravnd retention set 90d       # also 12w, 1y, or forever
sudo ravnd retention run           # delete what is too old now, without waiting
```

- With a period, the running server deletes older logs at start and then every hour.
- The age of a log counts from when ravnd stored it, not from the time written in the log.
  A host with a wrong clock cannot make its logs look old.
- Alerts are kept. An alert whose log lines were deleted still shows what happened, when
  and where; `ravnd alerts show` says that its lines are no longer stored.
- Deleting logs does not make the database file smaller. The space is used again for new
  logs.
- An update never deletes logs by itself: a server that had no period keeps everything
  until you set one.

