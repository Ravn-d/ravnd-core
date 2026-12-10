package mcp

import (
	"context"
	"encoding/json"
	"testing"
)

func TestHandler_Initialize(t *testing.T) {
	handler := NewHandler(true)

	req := &Request{
		JSONRPC: "2.0",
		Method:  "initialize",
		ID:      float64(1),
	}

	resp := handler.Handle(context.Background(), req)

	if resp.Error != nil {
		t.Fatalf("expected no error, got %v", resp.Error)
	}

	data := marshalJSON(t, resp.Result)
	var result InitializeResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("failed to unmarshal result: %v", err)
	}

	if result.ProtocolVersion != ProtocolVersion {
		t.Errorf("expected protocol version %s, got %s", ProtocolVersion, result.ProtocolVersion)
	}
	if result.ServerInfo.Name != ServerName {
		t.Errorf("expected server name %s, got %s", ServerName, result.ServerInfo.Name)
	}
}

func TestHandler_ToolsList(t *testing.T) {
	handler := NewHandler(true)

	handler.RegisterTool(Tool{
		Name:        "test_tool",
		Description: "A test tool",
		InputSchema: InputSchema{Type: "object"},
	}, func(ctx context.Context, args map[string]interface{}) ToolsCallResult {
		return ToolsCallResult{Content: []Content{TextContent("ok")}}
	})

	req := &Request{
		JSONRPC: "2.0",
		Method:  "tools/list",
		ID:      float64(2),
	}

	resp := handler.Handle(context.Background(), req)
	if resp.Error != nil {
		t.Fatalf("expected no error, got %v", resp.Error)
	}

	data := marshalJSON(t, resp.Result)
	var result ToolsListResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("failed to unmarshal result: %v", err)
	}

	if len(result.Tools) != 1 {
		t.Fatalf("expected 1 tool, got %d", len(result.Tools))
	}
	if result.Tools[0].Name != "test_tool" {
		t.Errorf("expected tool name test_tool, got %s", result.Tools[0].Name)
	}
}

func TestHandler_ToolsCall(t *testing.T) {
	handler := NewHandler(true)

	handler.RegisterTool(Tool{
		Name:        "echo",
		Description: "Echoes input",
		InputSchema: InputSchema{Type: "object"},
	}, func(ctx context.Context, args map[string]interface{}) ToolsCallResult {
		msg := stringArg(args, "message", "")
		return ToolsCallResult{Content: []Content{TextContent("echo: " + msg)}}
	})

	params := map[string]interface{}{
		"name":      "echo",
		"arguments": map[string]interface{}{"message": "hello"},
	}

	req := &Request{
		JSONRPC: "2.0",
		Method:  "tools/call",
		Params:  params,
		ID:      float64(3),
	}

	resp := handler.Handle(context.Background(), req)
	if resp.Error != nil {
		t.Fatalf("expected no error, got %v", resp.Error)
	}

	data := marshalJSON(t, resp.Result)
	var result ToolsCallResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("failed to unmarshal result: %v", err)
	}

	if len(result.Content) != 1 || result.Content[0].Text != "echo: hello" {
		t.Errorf("unexpected result: %+v", result)
	}
}

func TestHandler_ToolsCall_UnknownTool(t *testing.T) {
	handler := NewHandler(true)

	params := map[string]interface{}{
		"name":      "nonexistent",
		"arguments": map[string]interface{}{},
	}

	req := &Request{
		JSONRPC: "2.0",
		Method:  "tools/call",
		Params:  params,
		ID:      float64(4),
	}

	resp := handler.Handle(context.Background(), req)
	if resp.Error == nil {
		t.Fatal("expected error for unknown tool")
	}
	if resp.Error.Code != ErrorInvalidParams {
		t.Errorf("expected error code %d, got %d", ErrorInvalidParams, resp.Error.Code)
	}
}

func TestHandler_Ping(t *testing.T) {
	handler := NewHandler(true)

	req := &Request{
		JSONRPC: "2.0",
		Method:  "ping",
		ID:      float64(5),
	}

	resp := handler.Handle(context.Background(), req)
	if resp.Error != nil {
		t.Fatalf("expected no error for ping, got %v", resp.Error)
	}
}

func TestHandler_UnknownMethod(t *testing.T) {
	handler := NewHandler(true)

	req := &Request{
		JSONRPC: "2.0",
		Method:  "resources/list",
		ID:      float64(6),
	}

	resp := handler.Handle(context.Background(), req)
	if resp.Error == nil {
		t.Fatal("expected error for unknown method")
	}
	if resp.Error.Code != ErrorMethodNotFound {
		t.Errorf("expected error code %d, got %d", ErrorMethodNotFound, resp.Error.Code)
	}
}

func TestHandler_InitializeReportsBuildVersion(t *testing.T) {
	for _, tc := range []struct{ set, want string }{{"", "dev"}, {"1.2.3", "1.2.3"}} {
		handler := NewHandler(true)
		if tc.set != "" {
			handler.SetVersion(tc.set)
		}
		resp := handler.Handle(context.Background(), &Request{JSONRPC: "2.0", Method: "initialize", ID: float64(1)})
		if resp.Error != nil {
			t.Fatalf("expected no error, got %v", resp.Error)
		}
		var result InitializeResult
		if err := json.Unmarshal(marshalJSON(t, resp.Result), &result); err != nil {
			t.Fatalf("failed to unmarshal result: %v", err)
		}
		if result.ServerInfo.Version != tc.want {
			t.Errorf("version set to %q: want server version %q, got %q", tc.set, tc.want, result.ServerInfo.Version)
		}
	}
}
