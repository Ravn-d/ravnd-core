package mcp

import (
	"context"
	"log/slog"
	"os"
	"regexp"
	"strings"
)

type SecurityConfig struct {
	ReadOnly          bool
	AllowRemediation  bool
	MaxQueryResults   int
	MaxQueryTimeRange string
	BlockedPatterns   []string
	AllowedTables     []string
}

func DefaultSecurityConfig() SecurityConfig {
	return SecurityConfig{
		ReadOnly:          true,
		AllowRemediation:  false,
		MaxQueryResults:   10000,
		MaxQueryTimeRange: "30d",
		BlockedPatterns: []string{
			"DROP",
			"DELETE",
			"UPDATE",
			"INSERT",
			"ALTER",
			"TRUNCATE",
			"CREATE",
			"GRANT",
			"REVOKE",
		},
		AllowedTables: []string{
			"log_events",
			"agents",
			"alerts",
			"devices",
			"network_nodes",
		},
	}
}

type QueryValidator struct {
	config SecurityConfig
}

func NewQueryValidator(cfg SecurityConfig) *QueryValidator {
	return &QueryValidator{config: cfg}
}

func (v *QueryValidator) ValidateQuery(query string) error {
	upperQuery := strings.ToUpper(query)

	if v.config.ReadOnly {
		for _, pattern := range v.config.BlockedPatterns {
			if strings.Contains(upperQuery, pattern) {
				return &SecurityError{
					Code:    ErrCodeBlockedOperation,
					Message: "operation not allowed in read-only mode: " + pattern,
				}
			}
		}
	}

	return nil
}

func (v *QueryValidator) SanitizeInput(input string) string {
	sanitized := strings.ReplaceAll(input, "'", "''")

	dangerousPatterns := []string{
		"--",
		";",
		"/*",
		"*/",
		"@@",
		"@",
		"char(",
		"exec(",
		"execute(",
		"xp_",
		"sp_",
	}

	for _, pattern := range dangerousPatterns {
		sanitized = strings.ReplaceAll(sanitized, pattern, "")
	}

	return sanitized
}

func (v *QueryValidator) IsAllowedTable(tableName string) bool {
	if len(v.config.AllowedTables) == 0 {
		return true
	}

	lowerTable := strings.ToLower(tableName)
	for _, allowed := range v.config.AllowedTables {
		if strings.ToLower(allowed) == lowerTable {
			return true
		}
	}

	return false
}

type SecurityError struct {
	Code    int
	Message string
}

func (e *SecurityError) Error() string {
	return e.Message
}

const (
	ErrCodeBlockedOperation = 1001
	ErrCodeInvalidTable     = 1002
	ErrCodeRateLimited      = 1003
	ErrCodeUnauthorized     = 1004
)

type PIIScrubber struct {
	patterns map[string]*regexp.Regexp
}

func NewPIIScrubber() *PIIScrubber {
	return &PIIScrubber{
		patterns: map[string]*regexp.Regexp{
			"email":       regexp.MustCompile(`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`),
			"ssn":         regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
			"credit_card": regexp.MustCompile(`\b(?:\d{4}[-\s]?){3}\d{4}\b`),
			"phone":       regexp.MustCompile(`\b\d{3}[-.]?\d{3}[-.]?\d{4}\b`),
		},
	}
}

func (s *PIIScrubber) Scrub(text string) string {
	result := text

	for piiType, pattern := range s.patterns {
		switch piiType {
		case "email":
			result = pattern.ReplaceAllString(result, "[REDACTED_EMAIL]")
		case "ssn":
			result = pattern.ReplaceAllString(result, "[REDACTED_SSN]")
		case "credit_card":
			result = pattern.ReplaceAllString(result, "[REDACTED_CC]")
		case "phone":
			result = pattern.ReplaceAllString(result, "[REDACTED_PHONE]")
		}
	}

	return result
}

func (s *PIIScrubber) ContainsPII(text string) bool {
	for _, pattern := range s.patterns {
		if pattern.MatchString(text) {
			return true
		}
	}
	return false
}

type OutputSanitizer struct {
	patterns []*regexp.Regexp
}

func NewOutputSanitizer() *OutputSanitizer {
	return &OutputSanitizer{
		patterns: []*regexp.Regexp{
			regexp.MustCompile(`(?i)ignore\s+(all\s+)?previous\s+instructions`),
			regexp.MustCompile(`(?i)you\s+are\s+now\s+`),
			regexp.MustCompile(`(?i)disregard\s+(all\s+)?(prior|previous|above)`),
			regexp.MustCompile(`(?i)system\s*prompt\s*:`),
			regexp.MustCompile(`(?i)new\s+instructions?\s*:`),
			regexp.MustCompile(`(?i)<\s*/?\s*system\s*>`),
			regexp.MustCompile(`(?i)forget\s+(all\s+)?(prior|previous)\s+`),
			regexp.MustCompile(`(?i)override\s+(all\s+)?instructions`),
		},
	}
}

func (s *OutputSanitizer) Sanitize(text string) string {
	result := text
	for _, p := range s.patterns {
		result = p.ReplaceAllString(result, "[SANITIZED]")
	}
	return result
}

type SecurityMiddleware struct {
	Validator *QueryValidator
	Scrubber  *PIIScrubber
	Sanitizer *OutputSanitizer
	Audit     *AuditLogger
}

func NewSecurityMiddleware(cfg SecurityConfig) *SecurityMiddleware {
	return &SecurityMiddleware{
		Validator: NewQueryValidator(cfg),
		Scrubber:  NewPIIScrubber(),
		Sanitizer: NewOutputSanitizer(),
		Audit:     NewAuditLogger(true),
	}
}

func (m *SecurityMiddleware) WrapToolFunc(name string, fn ToolFunc) ToolFunc {
	return func(ctx context.Context, args map[string]interface{}) ToolsCallResult {
		m.Audit.LogToolCall(name, args, "mcp-client")

		if query, ok := args["query"].(string); ok {
			if err := m.Validator.ValidateQuery(query); err != nil {
				m.Audit.LogSecurityViolation(err.Error(), "mcp-client")
				return ErrorResult("security: " + err.Error())
			}
		}

		result := fn(ctx, args)

		for i, content := range result.Content {
			if content.Type == "text" && content.Text != "" {
				text := m.Scrubber.Scrub(content.Text)
				text = m.Sanitizer.Sanitize(text)
				result.Content[i].Text = text
			}
		}

		return result
	}
}

type AuditLogger struct {
	enabled bool
	logger  *slog.Logger
}

func NewAuditLogger(enabled bool) *AuditLogger {
	return &AuditLogger{
		enabled: enabled,
		logger:  slog.New(slog.NewJSONHandler(os.Stderr, nil)),
	}
}

func (a *AuditLogger) LogToolCall(toolName string, args map[string]interface{}, userID string) {
	if !a.enabled {
		return
	}
	a.logger.Info("mcp.tool_call",
		slog.String("tool", toolName),
		slog.String("user", userID),
		slog.Any("args", args),
	)
}

func (a *AuditLogger) LogQuery(query string, resultCount int, userID string) {
	if !a.enabled {
		return
	}
	a.logger.Info("mcp.query",
		slog.String("query", query),
		slog.Int("result_count", resultCount),
		slog.String("user", userID),
	)
}

func (a *AuditLogger) LogSecurityViolation(violation string, userID string) {
	if !a.enabled {
		return
	}
	a.logger.Warn("mcp.security_violation",
		slog.String("violation", violation),
		slog.String("user", userID),
	)
}
