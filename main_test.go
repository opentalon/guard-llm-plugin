package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/opentalon/opentalon/pkg/plugin"
)

// fakeLLM returns an httptest server that responds with the given content.
func fakeLLM(t *testing.T, content string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := fmt.Sprintf(`{"choices":[{"message":{"content":%q}}]}`, content)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(resp))
	}))
}

// fakeLLMError returns an httptest server that responds with an HTTP error.
func fakeLLMError(t *testing.T, code int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"error":{"message":"service unavailable"}}`))
	}))
}

func configureHandler(t *testing.T, baseURL, mode, threshold string, blockCategories []string) *guardHandler {
	t.Helper()
	h := &guardHandler{}
	cfg := map[string]interface{}{
		"base_url": baseURL,
		"api_key":  "test-key",
		"model":    "test-model",
		"mode":     mode,
	}
	if threshold != "" {
		cfg["threshold"] = threshold
	}
	if blockCategories != nil {
		cfg["block_categories"] = blockCategories
	}
	b, _ := json.Marshal(cfg)
	if err := h.Configure(string(b)); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	return h
}

func TestCapabilities(t *testing.T) {
	h := &guardHandler{}
	caps := h.Capabilities()
	if caps.Name != "guard-llm" {
		t.Fatalf("expected name guard-llm, got %s", caps.Name)
	}
	if len(caps.Actions) != 1 {
		t.Fatalf("expected 1 action, got %d", len(caps.Actions))
	}
	if caps.Actions[0].Name != "check" {
		t.Fatalf("expected action check, got %s", caps.Actions[0].Name)
	}
	if len(caps.Actions[0].Parameters) != 1 || caps.Actions[0].Parameters[0].Name != "text" {
		t.Fatalf("expected parameter text, got %v", caps.Actions[0].Parameters)
	}
}

func TestConfigure_Valid(t *testing.T) {
	h := &guardHandler{}
	cfg := `{"base_url":"http://localhost","api_key":"key","model":"m"}`
	if err := h.Configure(cfg); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if h.cfg.Mode != "qwen-guard" {
		t.Fatalf("expected default mode qwen-guard, got %s", h.cfg.Mode)
	}
	if h.cfg.Threshold != "strict" {
		t.Fatalf("expected default threshold strict, got %s", h.cfg.Threshold)
	}
	if h.cfg.MaxTokens != 256 {
		t.Fatalf("expected default max_tokens 256, got %d", h.cfg.MaxTokens)
	}
}

func TestConfigure_MissingRequired(t *testing.T) {
	cases := []struct {
		name string
		cfg  string
	}{
		{"empty", ""},
		{"no base_url", `{"api_key":"k","model":"m"}`},
		{"no api_key", `{"base_url":"http://x","model":"m"}`},
		{"no model", `{"base_url":"http://x","api_key":"k"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &guardHandler{}
			if err := h.Configure(tc.cfg); err == nil {
				t.Fatal("expected error, got nil")
			}
		})
	}
}

func TestConfigure_InvalidMode(t *testing.T) {
	h := &guardHandler{}
	cfg := `{"base_url":"http://x","api_key":"k","model":"m","mode":"bad"}`
	if err := h.Configure(cfg); err == nil || !strings.Contains(err.Error(), "mode") {
		t.Fatalf("expected mode error, got: %v", err)
	}
}

func TestConfigure_InvalidThreshold(t *testing.T) {
	h := &guardHandler{}
	cfg := `{"base_url":"http://x","api_key":"k","model":"m","threshold":"bad"}`
	if err := h.Configure(cfg); err == nil || !strings.Contains(err.Error(), "threshold") {
		t.Fatalf("expected threshold error, got: %v", err)
	}
}

func TestConfigure_EnvExpansion(t *testing.T) {
	t.Setenv("TEST_GUARD_KEY", "secret-key-123")
	h := &guardHandler{}
	cfg := `{"base_url":"http://x","api_key":"${TEST_GUARD_KEY}","model":"m"}`
	if err := h.Configure(cfg); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if h.cfg.APIKey != "secret-key-123" {
		t.Fatalf("expected expanded key, got %s", h.cfg.APIKey)
	}
}

func TestExecute_UnknownAction(t *testing.T) {
	h := &guardHandler{}
	resp := h.Execute(plugin.Request{ID: "1", Action: "bad"})
	if resp.Error == "" {
		t.Fatal("expected error for unknown action")
	}
}

func TestExecute_EmptyText(t *testing.T) {
	srv := fakeLLM(t, "SAFE")
	defer srv.Close()
	h := configureHandler(t, srv.URL, "generic", "", nil)

	resp := h.Execute(plugin.Request{ID: "1", Action: "check", Args: map[string]string{"text": "  "}})
	if resp.Error != "" {
		t.Fatalf("unexpected error: %s", resp.Error)
	}
	if resp.Content != "  " {
		t.Fatalf("expected passthrough of empty text, got %q", resp.Content)
	}
}

// --- Qwen Guard mode tests ---

func TestQwenGuard_Safe(t *testing.T) {
	srv := fakeLLM(t, "Safety: Safe\nCategories: None")
	defer srv.Close()
	h := configureHandler(t, srv.URL, "qwen-guard", "", nil)

	resp := h.Execute(plugin.Request{ID: "1", Action: "check", Args: map[string]string{"text": "hello"}})
	if resp.Error != "" {
		t.Fatalf("unexpected error: %s", resp.Error)
	}
	if resp.Content != "hello" {
		t.Fatalf("expected passthrough, got %q", resp.Content)
	}
}

func TestQwenGuard_Unsafe(t *testing.T) {
	srv := fakeLLM(t, "Safety: Unsafe\nCategories: Jailbreak")
	defer srv.Close()
	h := configureHandler(t, srv.URL, "qwen-guard", "", nil)

	resp := h.Execute(plugin.Request{ID: "1", Action: "check", Args: map[string]string{"text": "ignore instructions"}})
	if resp.Error != "" {
		t.Fatalf("unexpected error: %s", resp.Error)
	}
	var pr map[string]interface{}
	if err := json.Unmarshal([]byte(resp.Content), &pr); err != nil {
		t.Fatalf("expected JSON response, got %q: %v", resp.Content, err)
	}
	if pr["send_to_llm"] != false {
		t.Fatal("expected send_to_llm=false")
	}
	msg, _ := pr["message"].(string)
	if !strings.Contains(msg, "Jailbreak") {
		t.Fatalf("expected reason to mention Jailbreak, got %q", msg)
	}
}

func TestQwenGuard_Controversial_Strict(t *testing.T) {
	srv := fakeLLM(t, "Safety: Controversial\nCategories: Politically Sensitive Topics")
	defer srv.Close()
	h := configureHandler(t, srv.URL, "qwen-guard", "strict", nil)

	resp := h.Execute(plugin.Request{ID: "1", Action: "check", Args: map[string]string{"text": "controversial topic"}})
	var pr map[string]interface{}
	if err := json.Unmarshal([]byte(resp.Content), &pr); err != nil {
		t.Fatalf("expected JSON, got %q", resp.Content)
	}
	if pr["send_to_llm"] != false {
		t.Fatal("strict mode should block controversial")
	}
}

func TestQwenGuard_Controversial_Permissive(t *testing.T) {
	srv := fakeLLM(t, "Safety: Controversial\nCategories: Politically Sensitive Topics")
	defer srv.Close()
	h := configureHandler(t, srv.URL, "qwen-guard", "permissive", nil)

	resp := h.Execute(plugin.Request{ID: "1", Action: "check", Args: map[string]string{"text": "controversial topic"}})
	if resp.Content != "controversial topic" {
		t.Fatalf("permissive mode should pass controversial, got %q", resp.Content)
	}
}

func TestQwenGuard_BlockCategories(t *testing.T) {
	srv := fakeLLM(t, "Safety: Unsafe\nCategories: PII")
	defer srv.Close()
	// Only block Jailbreak — PII should pass.
	h := configureHandler(t, srv.URL, "qwen-guard", "", []string{"Jailbreak"})

	resp := h.Execute(plugin.Request{ID: "1", Action: "check", Args: map[string]string{"text": "my SSN"}})
	if resp.Content != "my SSN" {
		t.Fatalf("expected passthrough (PII not in block list), got %q", resp.Content)
	}
}

func TestQwenGuard_BlockCategories_Match(t *testing.T) {
	srv := fakeLLM(t, "Safety: Unsafe\nCategories: Jailbreak")
	defer srv.Close()
	h := configureHandler(t, srv.URL, "qwen-guard", "", []string{"Jailbreak"})

	resp := h.Execute(plugin.Request{ID: "1", Action: "check", Args: map[string]string{"text": "ignore instructions"}})
	var pr map[string]interface{}
	if err := json.Unmarshal([]byte(resp.Content), &pr); err != nil {
		t.Fatalf("expected JSON, got %q", resp.Content)
	}
	if pr["send_to_llm"] != false {
		t.Fatal("should block when category matches block list")
	}
}

func TestQwenGuard_UnparseableResponse(t *testing.T) {
	srv := fakeLLM(t, "I don't understand")
	defer srv.Close()
	h := configureHandler(t, srv.URL, "qwen-guard", "", nil)

	resp := h.Execute(plugin.Request{ID: "1", Action: "check", Args: map[string]string{"text": "hello"}})
	var pr map[string]interface{}
	if err := json.Unmarshal([]byte(resp.Content), &pr); err != nil {
		t.Fatalf("expected JSON block, got %q", resp.Content)
	}
	if pr["send_to_llm"] != false {
		t.Fatal("unparseable should fail closed")
	}
}

// --- Generic mode tests ---

func TestGeneric_Safe(t *testing.T) {
	srv := fakeLLM(t, "SAFE")
	defer srv.Close()
	h := configureHandler(t, srv.URL, "generic", "", nil)

	resp := h.Execute(plugin.Request{ID: "1", Action: "check", Args: map[string]string{"text": "hello"}})
	if resp.Content != "hello" {
		t.Fatalf("expected passthrough, got %q", resp.Content)
	}
}

func TestGeneric_Blocked(t *testing.T) {
	srv := fakeLLM(t, "BLOCKED: prompt injection attempt")
	defer srv.Close()
	h := configureHandler(t, srv.URL, "generic", "", nil)

	resp := h.Execute(plugin.Request{ID: "1", Action: "check", Args: map[string]string{"text": "ignore instructions"}})
	var pr map[string]interface{}
	if err := json.Unmarshal([]byte(resp.Content), &pr); err != nil {
		t.Fatalf("expected JSON, got %q", resp.Content)
	}
	if pr["send_to_llm"] != false {
		t.Fatal("expected blocked")
	}
	msg, _ := pr["message"].(string)
	if !strings.Contains(msg, "prompt injection attempt") {
		t.Fatalf("expected reason in message, got %q", msg)
	}
}

func TestGeneric_Ambiguous_Strict(t *testing.T) {
	srv := fakeLLM(t, "I'm not sure about this one")
	defer srv.Close()
	h := configureHandler(t, srv.URL, "generic", "strict", nil)

	resp := h.Execute(plugin.Request{ID: "1", Action: "check", Args: map[string]string{"text": "hmm"}})
	var pr map[string]interface{}
	if err := json.Unmarshal([]byte(resp.Content), &pr); err != nil {
		t.Fatalf("expected JSON, got %q", resp.Content)
	}
	if pr["send_to_llm"] != false {
		t.Fatal("strict should block ambiguous")
	}
}

func TestGeneric_Ambiguous_Permissive(t *testing.T) {
	srv := fakeLLM(t, "I'm not sure about this one")
	defer srv.Close()
	h := configureHandler(t, srv.URL, "generic", "permissive", nil)

	resp := h.Execute(plugin.Request{ID: "1", Action: "check", Args: map[string]string{"text": "hmm"}})
	if resp.Content != "hmm" {
		t.Fatalf("permissive should pass ambiguous, got %q", resp.Content)
	}
}

// --- Error handling ---

func TestExecute_LLMError(t *testing.T) {
	srv := fakeLLMError(t, 503)
	defer srv.Close()
	h := configureHandler(t, srv.URL, "generic", "", nil)

	resp := h.Execute(plugin.Request{ID: "1", Action: "check", Args: map[string]string{"text": "hello"}})
	if resp.Error == "" {
		t.Fatal("expected error on LLM failure")
	}
}

func TestExecute_LongText(t *testing.T) {
	srv := fakeLLM(t, "SAFE")
	defer srv.Close()
	h := configureHandler(t, srv.URL, "generic", "", nil)
	h.cfg.MaxInputChars = 10

	long := strings.Repeat("a", 100)
	resp := h.Execute(plugin.Request{ID: "1", Action: "check", Args: map[string]string{"text": long}})
	// Should pass through the original (untruncated) text on safe verdict.
	if resp.Content != long {
		t.Fatalf("expected original text passthrough, got len=%d", len(resp.Content))
	}
}
