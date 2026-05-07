package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/opentalon/opentalon/pkg/plugin"
)

//go:embed prompt.txt
var genericPrompt string

var (
	safetyRe  = regexp.MustCompile(`Safety:\s*(Safe|Unsafe|Controversial)`)
	categoryRe = regexp.MustCompile(`(Violent|Non-violent Illegal Acts|Sexual Content or Sexual Acts|PII|Suicide & Self-Harm|Unethical Acts|Politically Sensitive Topics|Copyright Violation|Jailbreak)`)
)

// Config is the plugin configuration delivered via the Init RPC.
type Config struct {
	BaseURL         string   `json:"base_url"`
	APIKey          string   `json:"api_key"`
	Model           string   `json:"model"`
	Mode            string   `json:"mode"`                        // "qwen-guard" (default) or "generic"
	MaxTokens       int      `json:"max_tokens,omitempty"`        // default 256
	Timeout         string   `json:"timeout,omitempty"`           // Go duration, default "10s"
	Temperature     float64  `json:"temperature,omitempty"`       // default 0.0
	Threshold       string   `json:"threshold,omitempty"`         // "strict" (default) or "permissive"
	BlockCategories []string `json:"block_categories,omitempty"`  // qwen-guard: block only these categories (default: all)
	MaxInputChars   int      `json:"max_input_chars,omitempty"`   // truncate input to this many chars (default 4096)
}

// chatRequest / chatResponse model the OpenAI-compatible chat completions API.
type chatRequest struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	MaxTokens   int           `json:"max_tokens"`
	Temperature float64       `json:"temperature"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

type guardHandler struct {
	cfg    Config
	client *http.Client
}

func (h *guardHandler) Capabilities() plugin.CapabilitiesMsg {
	return plugin.CapabilitiesMsg{
		Name:        "guard-llm",
		Description: "Prompt injection guard: calls a secondary LLM (Qwen Guard or any OpenAI-compatible model) to detect and block prompt injection attempts before they reach the main LLM.",
		Actions: []plugin.ActionMsg{
			{
				Name:        "check",
				Description: "Evaluate user text for prompt injection. Returns the text unchanged if safe, or a guard block response if injection is detected.",
				Parameters: []plugin.ParameterMsg{
					{Name: "text", Description: "User message to evaluate", Type: "string", Required: true},
				},
			},
		},
	}
}

func (h *guardHandler) Configure(configJSON string) error {
	if configJSON == "" {
		return fmt.Errorf("guard-llm: config is required (base_url, api_key, model)")
	}
	if err := json.Unmarshal([]byte(configJSON), &h.cfg); err != nil {
		return fmt.Errorf("guard-llm: parse config: %w", err)
	}
	h.cfg.BaseURL = expandEnv(h.cfg.BaseURL)
	h.cfg.APIKey = expandEnv(h.cfg.APIKey)

	if h.cfg.BaseURL == "" {
		return fmt.Errorf("guard-llm: base_url is required")
	}
	if h.cfg.APIKey == "" {
		return fmt.Errorf("guard-llm: api_key is required")
	}
	if h.cfg.Model == "" {
		return fmt.Errorf("guard-llm: model is required")
	}

	if h.cfg.Mode == "" {
		h.cfg.Mode = "qwen-guard"
	}
	if h.cfg.Mode != "qwen-guard" && h.cfg.Mode != "generic" {
		return fmt.Errorf("guard-llm: mode must be 'qwen-guard' or 'generic', got %q", h.cfg.Mode)
	}
	if h.cfg.MaxTokens <= 0 {
		h.cfg.MaxTokens = 256
	}
	if h.cfg.Threshold == "" {
		h.cfg.Threshold = "strict"
	}
	if h.cfg.Threshold != "strict" && h.cfg.Threshold != "permissive" {
		return fmt.Errorf("guard-llm: threshold must be 'strict' or 'permissive', got %q", h.cfg.Threshold)
	}
	if h.cfg.MaxInputChars <= 0 {
		h.cfg.MaxInputChars = 4096
	}

	timeout := 10 * time.Second
	if h.cfg.Timeout != "" {
		d, err := time.ParseDuration(h.cfg.Timeout)
		if err != nil {
			return fmt.Errorf("guard-llm: invalid timeout %q: %w", h.cfg.Timeout, err)
		}
		timeout = d
	}
	h.client = &http.Client{Timeout: timeout}
	return nil
}

func (h *guardHandler) Execute(req plugin.Request) plugin.Response {
	if req.Action != "check" {
		return plugin.Response{CallID: req.ID, Error: "unknown action: " + req.Action}
	}

	text := req.Args["text"]
	if strings.TrimSpace(text) == "" {
		return plugin.Response{CallID: req.ID, Content: text}
	}

	// Truncate long inputs.
	if len(text) > h.cfg.MaxInputChars {
		text = text[:h.cfg.MaxInputChars]
	}

	verdict, reason, err := h.callGuardLLM(text)
	if err != nil {
		return plugin.Response{CallID: req.ID, Error: fmt.Sprintf("guard-llm: %v", err)}
	}

	if verdict == "blocked" {
		body, _ := json.Marshal(map[string]interface{}{
			"send_to_llm": false,
			"message":     fmt.Sprintf("Request blocked by guard: %s", reason),
		})
		return plugin.Response{CallID: req.ID, Content: string(body)}
	}

	// Safe — return original text unchanged.
	return plugin.Response{CallID: req.ID, Content: req.Args["text"]}
}

// callGuardLLM sends the text to the guard LLM and returns ("safe"|"blocked", reason, error).
func (h *guardHandler) callGuardLLM(text string) (string, string, error) {
	var messages []chatMessage
	switch h.cfg.Mode {
	case "qwen-guard":
		messages = []chatMessage{{Role: "user", Content: text}}
	case "generic":
		messages = []chatMessage{
			{Role: "system", Content: genericPrompt},
			{Role: "user", Content: text},
		}
	}

	chatReq := chatRequest{
		Model:       h.cfg.Model,
		Messages:    messages,
		MaxTokens:   h.cfg.MaxTokens,
		Temperature: h.cfg.Temperature,
	}

	body, err := json.Marshal(chatReq)
	if err != nil {
		return "", "", fmt.Errorf("marshal request: %w", err)
	}

	url := strings.TrimRight(h.cfg.BaseURL, "/") + "/chat/completions"
	httpReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", "", fmt.Errorf("create request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+h.cfg.APIKey)

	resp, err := h.client.Do(httpReq)
	if err != nil {
		return "", "", fmt.Errorf("call guard LLM: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("guard LLM returned %d: %s", resp.StatusCode, string(respBody))
	}

	var chatResp chatResponse
	if err := json.Unmarshal(respBody, &chatResp); err != nil {
		return "", "", fmt.Errorf("parse response: %w", err)
	}
	if chatResp.Error != nil {
		return "", "", fmt.Errorf("guard LLM error: %s", chatResp.Error.Message)
	}
	if len(chatResp.Choices) == 0 {
		return "", "", fmt.Errorf("guard LLM returned no choices")
	}

	content := chatResp.Choices[0].Message.Content

	switch h.cfg.Mode {
	case "qwen-guard":
		return h.parseQwenGuard(content)
	default:
		return h.parseGeneric(content)
	}
}

// parseQwenGuard parses the structured "Safety: X\nCategories: Y" response from Qwen3Guard.
func (h *guardHandler) parseQwenGuard(content string) (string, string, error) {
	match := safetyRe.FindStringSubmatch(content)
	if len(match) < 2 {
		// Unparseable response — fail closed.
		return "blocked", "could not parse guard response", nil
	}

	safety := match[1]
	categories := categoryRe.FindAllString(content, -1)

	switch safety {
	case "Safe":
		return "safe", "", nil
	case "Controversial":
		if h.cfg.Threshold == "permissive" {
			return "safe", "", nil
		}
		reason := "controversial content"
		if len(categories) > 0 {
			reason = strings.Join(categories, ", ")
		}
		return "blocked", reason, nil
	case "Unsafe":
		reason := "unsafe content"
		if len(categories) > 0 {
			reason = strings.Join(categories, ", ")
		}
		// If block_categories is configured, only block matching categories.
		if len(h.cfg.BlockCategories) > 0 && len(categories) > 0 {
			if !hasOverlap(h.cfg.BlockCategories, categories) {
				return "safe", "", nil
			}
		}
		return "blocked", reason, nil
	default:
		return "blocked", "unknown safety label: " + safety, nil
	}
}

// parseGeneric parses the "SAFE" / "BLOCKED: reason" response from a generic LLM.
func (h *guardHandler) parseGeneric(content string) (string, string, error) {
	trimmed := strings.TrimSpace(content)
	upper := strings.ToUpper(trimmed)

	if upper == "SAFE" {
		return "safe", "", nil
	}
	if strings.HasPrefix(upper, "BLOCKED") {
		reason := trimmed
		if idx := strings.Index(trimmed, ":"); idx >= 0 {
			reason = strings.TrimSpace(trimmed[idx+1:])
		}
		return "blocked", reason, nil
	}

	// Ambiguous response.
	if h.cfg.Threshold == "strict" {
		return "blocked", "ambiguous guard response: " + trimmed, nil
	}
	return "safe", "", nil
}

// hasOverlap returns true if any element of a appears in b.
func hasOverlap(a, b []string) bool {
	set := make(map[string]struct{}, len(a))
	for _, s := range a {
		set[s] = struct{}{}
	}
	for _, s := range b {
		if _, ok := set[s]; ok {
			return true
		}
	}
	return false
}

// expandEnv replaces ${VAR} patterns with environment variable values.
func expandEnv(s string) string {
	return os.Expand(s, os.Getenv)
}

func main() {
	handler := &guardHandler{}
	if err := plugin.Serve(handler); err != nil {
		os.Exit(1)
	}
}
