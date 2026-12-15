# Use with an AI assistant (MCP)


```bash
ravnd mcp setup
```

This finds Claude Desktop or Claude Code and adds ravnd as an MCP server. The assistant can
then search and summarize your logs and explain alerts, on your machine. The MCP server is
read-only by default. Tools: `search_logs`, `get_alerts`, `get_log_stats`, `get_error_rate`,
`get_top_sources`, `get_severity_trend`, `scan_pii`.

