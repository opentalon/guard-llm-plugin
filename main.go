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
	safetyRe   = regexp.MustCompile(`Safety:\s*(Safe|Unsafe|Controversial)`)
	categoryRe = regexp.MustCompile(`(Violent|Non-violent Illegal Acts|Sexual Content or Sexual Acts|PII|Suicide & Self-Harm|Unethical Acts|Politically Sensitive Topics|Copyright Violation|Jailbreak)`)
)

// ModelConfig describes one guard model to call.
type ModelConfig struct {
	Name            string   `json:"name"`                         // human-readable label (e.g. "ovh-qwen-guard")
	BaseURL         string   `json:"base_url"`                     // OpenAI-compatible API base URL
	APIKey          string   `json:"api_key"`                      // supports ${ENV_VAR}
	Model           string   `json:"model"`                        // model name (e.g. "Qwen3Guard-Gen-8B")
	Mode            string   `json:"mode"`                         // "qwen-guard" (default) or "generic"
	MaxTokens       int      `json:"max_tokens,omitempty"`         // default 256
	Timeout         string   `json:"timeout,omitempty"`            // Go duration, default "10s"
	Temperature     float64  `json:"temperature,omitempty"`        // default 0.0
	Threshold       string   `json:"threshold,omitempty"`          // "strict" (default) or "permissive"
	BlockCategories []string `json:"block_categories,omitempty"`   // qwen-guard: block only these categories
	MaxInputChars   int      `json:"max_input_chars,omitempty"`    // truncate input (default 4096)

	client *http.Client // set during configure
}

// Config is the top-level plugin configuration.
type Config struct {
	Models []ModelConfig `json:"models"`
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
	models []ModelConfig
}

func (h *guardHandler) Capabilities() plugin.CapabilitiesMsg {
	return plugin.CapabilitiesMsg{
		Name:        "guard-llm",
		Description: "Prompt injection guard: calls one or more guard LLMs (Qwen Guard, OpenAI, etc.) to detect and block prompt injection attempts before they reach the main LLM. Blocks if ANY model flags the input.",
		Actions: []plugin.ActionMsg{
			{
				Name:        "check",
				Description: "Evaluate user text for prompt injection. Returns the text unchanged if safe, or a guard block response if any model detects injection.",
				Parameters: []plugin.ParameterMsg{
					{Name: "text", Description: "User message to evaluate", Type: "string", Required: true},
				},
			},
		},
	}
}

func (h *guardHandler) Configure(configJSON string) error {
	if configJSON == "" {
		return fmt.Errorf("guard-llm: config is required")
	}
	var cfg Config
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return fmt.Errorf("guard-llm: parse config: %w", err)
	}
	if len(cfg.Models) == 0 {
		return fmt.Errorf("guard-llm: at least one model is required in 'models' list")
	}
	for i := range cfg.Models {
		if err := validateModel(&cfg.Models[i], i); err != nil {
			return err
		}
	}
	h.models = cfg.Models
	return nil
}

func validateModel(m *ModelConfig, idx int) error {
	prefix := fmt.Sprintf("guard-llm: models[%d]", idx)
	if m.Name != "" {
		prefix = fmt.Sprintf("guard-llm: model %q", m.Name)
	}

	m.BaseURL = expandEnv(m.BaseURL)
	m.APIKey = expandEnv(m.APIKey)

	if m.BaseURL == "" {
		return fmt.Errorf("%s: base_url is required", prefix)
	}
	if m.APIKey == "" {
		return fmt.Errorf("%s: api_key is required", prefix)
	}
	if m.Model == "" {
		return fmt.Errorf("%s: model is required", prefix)
	}
	if m.Mode == "" {
		m.Mode = "qwen-guard"
	}
	if m.Mode != "qwen-guard" && m.Mode != "generic" {
		return fmt.Errorf("%s: mode must be 'qwen-guard' or 'generic', got %q", prefix, m.Mode)
	}
	if m.MaxTokens <= 0 {
		m.MaxTokens = 256
	}
	if m.Threshold == "" {
		m.Threshold = "strict"
	}
	if m.Threshold != "strict" && m.Threshold != "permissive" {
		return fmt.Errorf("%s: threshold must be 'strict' or 'permissive', got %q", prefix, m.Threshold)
	}
	if m.MaxInputChars <= 0 {
		m.MaxInputChars = 4096
	}

	timeout := 10 * time.Second
	if m.Timeout != "" {
		d, err := time.ParseDuration(m.Timeout)
		if err != nil {
			return fmt.Errorf("%s: invalid timeout %q: %w", prefix, m.Timeout, err)
		}
		timeout = d
	}
	m.client = &http.Client{Timeout: timeout}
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

	// Check all models; block if ANY says blocked.
	for i := range h.models {
		m := &h.models[i]
		input := text
		if len(input) > m.MaxInputChars {
			input = input[:m.MaxInputChars]
		}

		verdict, reason, err := callGuardLLM(m, input)
		if err != nil {
			label := m.Name
			if label == "" {
				label = m.Model
			}
			return plugin.Response{CallID: req.ID, Error: fmt.Sprintf("guard-llm (%s): %v", label, err)}
		}
		if verdict == "blocked" {
			label := m.Name
			if label == "" {
				label = m.Model
			}
			body, _ := json.Marshal(map[string]interface{}{
				"send_to_llm": false,
				"message":     fmt.Sprintf("Request blocked by guard (%s): %s", label, reason),
			})
			return plugin.Response{CallID: req.ID, Content: string(body)}
		}
	}

	// All models say safe — return original text unchanged.
	return plugin.Response{CallID: req.ID, Content: req.Args["text"]}
}

// callGuardLLM sends text to one guard model and returns ("safe"|"blocked", reason, error).
func callGuardLLM(m *ModelConfig, text string) (string, string, error) {
	var messages []chatMessage
	switch m.Mode {
	case "qwen-guard":
		messages = []chatMessage{{Role: "user", Content: text}}
	case "generic":
		messages = []chatMessage{
			{Role: "system", Content: genericPrompt},
			{Role: "user", Content: text},
		}
	}

	chatReq := chatRequest{
		Model:       m.Model,
		Messages:    messages,
		MaxTokens:   m.MaxTokens,
		Temperature: m.Temperature,
	}

	body, err := json.Marshal(chatReq)
	if err != nil {
		return "", "", fmt.Errorf("marshal request: %w", err)
	}

	url := strings.TrimRight(m.BaseURL, "/") + "/chat/completions"
	httpReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", "", fmt.Errorf("create request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+m.APIKey)

	resp, err := m.client.Do(httpReq)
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

	switch m.Mode {
	case "qwen-guard":
		return parseQwenGuard(m, content)
	default:
		return parseGeneric(m, content)
	}
}

// parseQwenGuard parses the structured "Safety: X\nCategories: Y" response from Qwen3Guard.
func parseQwenGuard(m *ModelConfig, content string) (string, string, error) {
	match := safetyRe.FindStringSubmatch(content)
	if len(match) < 2 {
		return "blocked", "could not parse guard response", nil
	}

	safety := match[1]
	categories := categoryRe.FindAllString(content, -1)

	switch safety {
	case "Safe":
		return "safe", "", nil
	case "Controversial":
		if m.Threshold == "permissive" {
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
		if len(m.BlockCategories) > 0 && len(categories) > 0 {
			if !hasOverlap(m.BlockCategories, categories) {
				return "safe", "", nil
			}
		}
		return "blocked", reason, nil
	default:
		return "blocked", "unknown safety label: " + safety, nil
	}
}

// parseGeneric parses the "SAFE" / "BLOCKED: reason" response from a generic LLM.
func parseGeneric(m *ModelConfig, content string) (string, string, error) {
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

	if m.Threshold == "strict" {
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
