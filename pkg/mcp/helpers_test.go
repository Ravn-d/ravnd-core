package mcp

import (
	"encoding/json"
	"testing"
)

func marshalJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("encode JSON: %v", err)
	}
	return data
}

func decodeOutput(t *testing.T, result ToolsCallResult) map[string]interface{} {
	t.Helper()
	if len(result.Content) == 0 {
		t.Fatalf("tool result has no content")
	}
	var output map[string]interface{}
	if err := json.Unmarshal([]byte(result.Content[0].Text), &output); err != nil {
		t.Fatalf("decode tool output: %v", err)
	}
	return output
}

func numberField(t *testing.T, m map[string]interface{}, key string) float64 {
	t.Helper()
	v, ok := m[key].(float64)
	if !ok {
		t.Fatalf("field %q is %T, want number", key, m[key])
	}
	return v
}

func objectField(t *testing.T, m map[string]interface{}, key string) map[string]interface{} {
	t.Helper()
	v, ok := m[key].(map[string]interface{})
	if !ok {
		t.Fatalf("field %q is %T, want object", key, m[key])
	}
	return v
}

func arrayField(t *testing.T, m map[string]interface{}, key string) []interface{} {
	t.Helper()
	v, ok := m[key].([]interface{})
	if !ok {
		t.Fatalf("field %q is %T, want array", key, m[key])
	}
	return v
}
