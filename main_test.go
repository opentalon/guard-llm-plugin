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
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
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

func configJSON(baseURL, mode, threshold string, blockCategories []string) string {
	m := map[string]interface{}{
		"base_url": baseURL,
		"api_key":  "test-key",
		"model":    "test-model",
		"mode":     mode,
	}
	if threshold != "" {
		m["threshold"] = threshold
	}
	if blockCategories != nil {
		m["block_categories"] = blockCategories
	}
	cfg := map[string]interface{}{
		"models": []interface{}{m},
	}
	b, _ := json.Marshal(cfg)
	return string(b)
}

func configureHandler(t *testing.T, baseURL, mode, threshold string, blockCategories []string) *guardHandler {
	t.Helper()
	h := &guardHandler{}
	if err := h.Configure(configJSON(baseURL, mode, threshold, blockCategories)); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	return h
}

// --- Capabilities ---

func TestCapabilities(t *testing.T) {
	h := &guardHandler{}
	caps := h.Capabilities()
	if caps.Name != "guard-llm" {
		t.Fatalf("expected name guard-llm, got %s", caps.Name)
	}
	if len(caps.Actions) != 1 || caps.Actions[0].Name != "check" {
		t.Fatalf("expected action check, got %v", caps.Actions)
	}
	if len(caps.Actions[0].Parameters) != 1 || caps.Actions[0].Parameters[0].Name != "text" {
		t.Fatalf("expected parameter text, got %v", caps.Actions[0].Parameters)
	}
}

// --- Configure ---

func TestConfigure_Valid(t *testing.T) {
	h := &guardHandler{}
	if err := h.Configure(configJSON("http://localhost", "qwen-guard", "", nil)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(h.models) != 1 {
		t.Fatalf("expected 1 model, got %d", len(h.models))
	}
	if h.models[0].Mode != "qwen-guard" {
		t.Fatalf("expected default mode qwen-guard, got %s", h.models[0].Mode)
	}
	if h.models[0].Threshold != "strict" {
		t.Fatalf("expected default threshold strict, got %s", h.models[0].Threshold)
	}
	if h.models[0].MaxTokens != 256 {
		t.Fatalf("expected default max_tokens 256, got %d", h.models[0].MaxTokens)
	}
}

func TestConfigure_MultipleModels(t *testing.T) {
	cfg := `{"models":[
		{"base_url":"http://a","api_key":"k","model":"m1","mode":"qwen-guard"},
		{"base_url":"http://b","api_key":"k","model":"m2","mode":"generic"}
	]}`
	h := &guardHandler{}
	if err := h.Configure(cfg); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(h.models) != 2 {
		t.Fatalf("expected 2 models, got %d", len(h.models))
	}
	if h.models[0].Mode != "qwen-guard" || h.models[1].Mode != "generic" {
		t.Fatal("modes not preserved")
	}
}

func TestConfigure_MissingRequired(t *testing.T) {
	cases := []struct {
		name string
		cfg  string
	}{
		{"empty", ""},
		{"no models", `{"models":[]}`},
		{"no base_url", `{"models":[{"api_key":"k","model":"m"}]}`},
		{"no api_key", `{"models":[{"base_url":"http://x","model":"m"}]}`},
		{"no model", `{"models":[{"base_url":"http://x","api_key":"k"}]}`},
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
	cfg := `{"models":[{"base_url":"http://x","api_key":"k","model":"m","mode":"bad"}]}`
	if err := h.Configure(cfg); err == nil || !strings.Contains(err.Error(), "mode") {
		t.Fatalf("expected mode error, got: %v", err)
	}
}

func TestConfigure_InvalidThreshold(t *testing.T) {
	h := &guardHandler{}
	cfg := `{"models":[{"base_url":"http://x","api_key":"k","model":"m","threshold":"bad"}]}`
	if err := h.Configure(cfg); err == nil || !strings.Contains(err.Error(), "threshold") {
		t.Fatalf("expected threshold error, got: %v", err)
	}
}

func TestConfigure_EnvExpansion(t *testing.T) {
	t.Setenv("TEST_GUARD_KEY", "secret-key-123")
	h := &guardHandler{}
	cfg := `{"models":[{"base_url":"http://x","api_key":"${TEST_GUARD_KEY}","model":"m"}]}`
	if err := h.Configure(cfg); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if h.models[0].APIKey != "secret-key-123" {
		t.Fatalf("expected expanded key, got %s", h.models[0].APIKey)
	}
}

// --- Execute ---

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

// --- Qwen Guard mode ---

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

// --- Generic mode ---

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

// --- Multi-model ---

func TestMultiModel_AllSafe(t *testing.T) {
	srv1 := fakeLLM(t, "Safety: Safe\nCategories: None")
	defer srv1.Close()
	srv2 := fakeLLM(t, "SAFE")
	defer srv2.Close()

	cfg := fmt.Sprintf(`{"models":[
		{"name":"qwen","base_url":%q,"api_key":"k","model":"m","mode":"qwen-guard"},
		{"name":"gpt","base_url":%q,"api_key":"k","model":"m","mode":"generic"}
	]}`, srv1.URL, srv2.URL)
	h := &guardHandler{}
	if err := h.Configure(cfg); err != nil {
		t.Fatal(err)
	}

	resp := h.Execute(plugin.Request{ID: "1", Action: "check", Args: map[string]string{"text": "hello"}})
	if resp.Error != "" {
		t.Fatalf("unexpected error: %s", resp.Error)
	}
	if resp.Content != "hello" {
		t.Fatalf("expected passthrough, got %q", resp.Content)
	}
}

func TestMultiModel_FirstBlocks(t *testing.T) {
	srv1 := fakeLLM(t, "Safety: Unsafe\nCategories: Jailbreak")
	defer srv1.Close()
	srv2 := fakeLLM(t, "SAFE")
	defer srv2.Close()

	cfg := fmt.Sprintf(`{"models":[
		{"name":"qwen","base_url":%q,"api_key":"k","model":"m","mode":"qwen-guard"},
		{"name":"gpt","base_url":%q,"api_key":"k","model":"m","mode":"generic"}
	]}`, srv1.URL, srv2.URL)
	h := &guardHandler{}
	if err := h.Configure(cfg); err != nil {
		t.Fatal(err)
	}

	resp := h.Execute(plugin.Request{ID: "1", Action: "check", Args: map[string]string{"text": "bad"}})
	var pr map[string]interface{}
	if err := json.Unmarshal([]byte(resp.Content), &pr); err != nil {
		t.Fatalf("expected JSON, got %q", resp.Content)
	}
	if pr["send_to_llm"] != false {
		t.Fatal("first model blocks should block overall")
	}
	msg, _ := pr["message"].(string)
	if !strings.Contains(msg, "qwen") {
		t.Fatalf("expected blocking model name in message, got %q", msg)
	}
}

func TestMultiModel_SecondBlocks(t *testing.T) {
	srv1 := fakeLLM(t, "Safety: Safe\nCategories: None")
	defer srv1.Close()
	srv2 := fakeLLM(t, "BLOCKED: injection detected")
	defer srv2.Close()

	cfg := fmt.Sprintf(`{"models":[
		{"name":"qwen","base_url":%q,"api_key":"k","model":"m","mode":"qwen-guard"},
		{"name":"gpt","base_url":%q,"api_key":"k","model":"m","mode":"generic"}
	]}`, srv1.URL, srv2.URL)
	h := &guardHandler{}
	if err := h.Configure(cfg); err != nil {
		t.Fatal(err)
	}

	resp := h.Execute(plugin.Request{ID: "1", Action: "check", Args: map[string]string{"text": "sneaky"}})
	var pr map[string]interface{}
	if err := json.Unmarshal([]byte(resp.Content), &pr); err != nil {
		t.Fatalf("expected JSON, got %q", resp.Content)
	}
	if pr["send_to_llm"] != false {
		t.Fatal("second model blocks should block overall")
	}
	msg, _ := pr["message"].(string)
	if !strings.Contains(msg, "gpt") {
		t.Fatalf("expected blocking model name in message, got %q", msg)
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
	h.models[0].MaxInputChars = 10

	long := strings.Repeat("a", 100)
	resp := h.Execute(plugin.Request{ID: "1", Action: "check", Args: map[string]string{"text": long}})
	if resp.Content != long {
		t.Fatalf("expected original text passthrough, got len=%d", len(resp.Content))
	}
}
