package mcp

func (t *Tools) searchLogsTool() Tool {
	return Tool{
		Name:        "search_logs",
		Description: "Search security logs using LogQL-like query syntax. Returns matching log entries with metadata.",
		InputSchema: InputSchema{
			Type: "object",
			Properties: map[string]Property{
				"query": {
					Type:        "string",
					Description: "LogQL query (e.g., {level=\"ERROR\"}, {source=\"nginx\"} |= \"timeout\")",
				},
				"limit": {
					Type:        "integer",
					Description: "Maximum number of results to return",
					Default:     100,
				},
				"time_range": {
					Type:        "string",
					Description: "Time range to search (e.g., 1h, 24h, 7d)",
					Default:     "24h",
				},
			},
			Required: []string{"query"},
		},
	}
}

func (t *Tools) getErrorRateTool() Tool {
	return Tool{
		Name:        "get_error_rate",
		Description: "Calculate error rate and velocity over a time period. Useful for detecting error spikes.",
		InputSchema: InputSchema{
			Type: "object",
			Properties: map[string]Property{
				"time_range": {
					Type:        "string",
					Description: "Time range to analyze (e.g., 1h, 24h)",
					Default:     "1h",
				},
				"service": {
					Type:        "string",
					Description: "Filter by specific service/source name",
				},
			},
		},
	}
}

func (t *Tools) getLogStatsTool() Tool {
	return Tool{
		Name:        "get_log_stats",
		Description: "Get overall statistics about logs in the database.",
		InputSchema: InputSchema{
			Type:       "object",
			Properties: map[string]Property{},
		},
	}
}

func (t *Tools) scanPIITool() Tool {
	return Tool{
		Name:        "scan_pii",
		Description: "Scan logs for potential PII (personally identifiable information) patterns like emails, SSNs, credit cards.",
		InputSchema: InputSchema{
			Type: "object",
			Properties: map[string]Property{
				"sample_size": {
					Type:        "integer",
					Description: "Number of recent logs to scan",
					Default:     1000,
				},
			},
		},
	}
}

func (t *Tools) getTopSourcesTool() Tool {
	return Tool{
		Name:        "get_top_sources",
		Description: "Get the top log sources by volume.",
		InputSchema: InputSchema{
			Type: "object",
			Properties: map[string]Property{
				"limit": {
					Type:        "integer",
					Description: "Number of sources to return",
					Default:     10,
				},
				"time_range": {
					Type:        "string",
					Description: "Time range to analyze",
					Default:     "24h",
				},
			},
		},
	}
}

func (t *Tools) getSeverityTrendTool() Tool {
	return Tool{
		Name:        "get_severity_trend",
		Description: "Get severity distribution over time to identify trends.",
		InputSchema: InputSchema{
			Type: "object",
			Properties: map[string]Property{
				"time_range": {
					Type:        "string",
					Description: "Time range to analyze",
					Default:     "24h",
				},
				"bucket": {
					Type:        "string",
					Description: "Time bucket size (hour, day)",
					Default:     "hour",
				},
			},
		},
	}
}

func (t *Tools) getAlertsTool() Tool {
	return Tool{
		Name:        "get_alerts",
		Description: "List the alerts that detection rules raised, most severe and most recent first, each with the log lines that caused it.",
		InputSchema: InputSchema{
			Type: "object",
			Properties: map[string]Property{
				"status": {
					Type:        "string",
					Description: "Which alerts to return",
					Default:     "open",
					Enum:        []string{"open", "acknowledged", "all"},
				},
				"limit": {
					Type:        "integer",
					Description: "Number of alerts to return",
					Default:     20,
				},
			},
		},
	}
}
