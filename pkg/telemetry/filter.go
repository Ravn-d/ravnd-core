package telemetry

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
)

type Filter struct {
	blockedFields   []string
	blockedPatterns []*regexp.Regexp
}

func NewFilter() *Filter {
	return &Filter{
		blockedFields: []string{
			"message",
			"raw_log",
			"command_line",
			"username",
			"user_id",
			"email",
			"password",
			"token",
			"secret",
			"api_key",
			"source_ip",
			"target_ip",
			"ip_address",
			"hostname",
			"file_path",
			"executable_path",
		},
		blockedPatterns: []*regexp.Regexp{
			regexp.MustCompile(`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`),
			regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
			regexp.MustCompile(`\b(?:\d{4}[-\s]?){3}\d{4}\b`),
			regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`),
			regexp.MustCompile(`(?i)(password|secret|token|api[_-]?key|auth)[=:]\S+`),
		},
	}
}

func (f *Filter) Sanitize(payload interface{}) (interface{}, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal payload: %w", err)
	}

	var m map[string]interface{}
	if err := json.Unmarshal(data, &m); err != nil {
		return payload, nil
	}

	f.sanitizeMap(m)

	return m, nil
}

func (f *Filter) sanitizeMap(m map[string]interface{}) {
	for key, value := range m {
		lowerKey := strings.ToLower(key)

		blocked := false
		for _, blockedField := range f.blockedFields {
			if strings.Contains(lowerKey, blockedField) {
				delete(m, key)
				blocked = true
				break
			}
		}

		if blocked {
			continue
		}

		switch v := value.(type) {
		case string:
			m[key] = f.sanitizeString(v)
		case map[string]interface{}:
			f.sanitizeMap(v)
		case []interface{}:
			f.sanitizeSlice(v)
		}
	}
}

func (f *Filter) sanitizeSlice(s []interface{}) {
	for i, item := range s {
		switch v := item.(type) {
		case string:
			s[i] = f.sanitizeString(v)
		case map[string]interface{}:
			f.sanitizeMap(v)
		case []interface{}:
			f.sanitizeSlice(v)
		}
	}
}

func (f *Filter) sanitizeString(s string) string {
	result := s
	for _, pattern := range f.blockedPatterns {
		result = pattern.ReplaceAllString(result, "[REDACTED]")
	}
	return result
}

func (f *Filter) Validate(payload interface{}) error {
	val := reflect.ValueOf(payload)
	if val.Kind() == reflect.Pointer {
		val = val.Elem()
	}

	if val.Kind() != reflect.Struct {
		return nil
	}

	typ := val.Type()
	for i := 0; i < val.NumField(); i++ {
		if err := f.checkField(typ.Field(i), val.Field(i)); err != nil {
			return err
		}
	}

	return nil
}

func (f *Filter) checkField(field reflect.StructField, value reflect.Value) error {
	jsonTag := field.Tag.Get("json")
	if jsonTag == "" {
		return nil
	}

	jsonName := strings.Split(jsonTag, ",")[0]
	if f.isBlockedName(jsonName) {
		return fmt.Errorf("payload contains blocked field: %s", jsonName)
	}

	if value.Kind() == reflect.String && f.hasSensitiveValue(value.String()) {
		return fmt.Errorf("payload contains sensitive data in field %s", jsonName)
	}
	return nil
}

func (f *Filter) isBlockedName(name string) bool {
	lower := strings.ToLower(name)
	for _, blocked := range f.blockedFields {
		if strings.Contains(lower, blocked) {
			return true
		}
	}
	return false
}

func (f *Filter) hasSensitiveValue(value string) bool {
	for _, pattern := range f.blockedPatterns {
		if pattern.MatchString(value) {
			return true
		}
	}
	return false
}

func (f *Filter) IsAllowed(payload interface{}) bool {
	return f.Validate(payload) == nil
}
