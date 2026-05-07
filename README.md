# Guard LLM Plugin

[![CI](https://github.com/opentalon/guard-llm-plugin/actions/workflows/ci.yml/badge.svg)](https://github.com/opentalon/guard-llm-plugin/actions/workflows/ci.yml)

Standalone OpenTalon plugin that acts as a **prompt injection guard**: calls one or more guard LLMs to evaluate user messages before they reach the main LLM. If **any** model flags the input, the request is blocked.

Supports two modes per model:

- **`qwen-guard`** — Uses [Qwen3Guard-Gen-8B](https://huggingface.co/Qwen/Qwen3Guard-Gen-8B) (e.g. via [OVH AI Endpoints](https://www.ovhcloud.com/en/public-cloud/ai-endpoints/catalog/qwen-guard-gen-8b/)). Parses the structured `Safety: Safe|Unsafe|Controversial` output natively.
- **`generic`** — Uses any OpenAI-compatible LLM with a built-in classification prompt.

Depends on [github.com/opentalon/opentalon](https://github.com/opentalon/opentalon) `pkg/plugin` SDK only.

## Spec

| Item | Value |
|------|--------|
| **Plugin ID** | `guard-llm` |
| **Action** | `check` |

**Parameters**

| Name | Type | Required | Description |
|------|------|----------|-------------|
| `text` | string | yes | User message to evaluate |

**Return (content preparer guard use)**

- **If safe** (all models agree): returns the original text unchanged (passthrough to LLM).
- **If blocked** (any model flags): returns JSON so the orchestrator skips the LLM:
  ```json
  {"send_to_llm": false, "message": "Request blocked by guard (model-name): <reason>"}
  ```

## Model Configuration

Each entry in the `models` list configures one guard LLM:

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `name` | string | — | Human-readable label (shown in block messages) |
| `base_url` | string | *required* | OpenAI-compatible API base URL |
| `api_key` | string | *required* | API key (supports `${ENV_VAR}` expansion) |
| `model` | string | *required* | Model name |
| `mode` | string | `qwen-guard` | `qwen-guard` or `generic` |
| `max_tokens` | int | `256` | Max tokens for guard response |
| `timeout` | string | `10s` | HTTP timeout (Go duration) |
| `temperature` | float | `0.0` | Temperature for guard LLM |
| `threshold` | string | `strict` | `strict` (block ambiguous) or `permissive` (pass ambiguous) |
| `block_categories` | []string | all | Qwen Guard only: block only these categories |
| `max_input_chars` | int | `4096` | Truncate input before sending to guard LLM |

**Qwen Guard categories:** `Violent`, `Non-violent Illegal Acts`, `Sexual Content or Sexual Acts`, `PII`, `Suicide & Self-Harm`, `Unethical Acts`, `Politically Sensitive Topics`, `Copyright Violation`, `Jailbreak`

## Development

```sh
go build ./...
go test -race -count=1 -v ./...
```

## Config (in OpenTalon config.yaml)

**Multiple guard models (recommended — defense in depth):**

```yaml
plugins:
  guard-llm:
    enabled: true
    github: "opentalon/guard-llm-plugin"
    ref: "master"
    config:
      models:
        - name: "ovh-qwen-guard"
          base_url: "https://oai.endpoints.kepler.ai.cloud.ovh.net/v1"
          api_key: "${OVH_AI_ENDPOINTS_ACCESS_TOKEN}"
          model: "Qwen3Guard-Gen-8B"
          mode: "qwen-guard"
          threshold: "strict"
        - name: "openai-guard"
          base_url: "https://api.openai.com/v1"
          api_key: "${OPENAI_GUARD_API_KEY}"
          model: "gpt-4o-mini"
          mode: "generic"
          threshold: "strict"

orchestrator:
  content_preparers:
    - plugin: guard-llm
      action: check
      arg_key: text
      guard: true        # runs before EVERY LLM call
      fail_open: false   # fail-closed: block on error
```

**Single model (Qwen Guard only):**

```yaml
plugins:
  guard-llm:
    enabled: true
    github: "opentalon/guard-llm-plugin"
    ref: "master"
    config:
      models:
        - name: "qwen-guard"
          base_url: "https://oai.endpoints.kepler.ai.cloud.ovh.net/v1"
          api_key: "${OVH_AI_ENDPOINTS_ACCESS_TOKEN}"
          model: "Qwen3Guard-Gen-8B"
          mode: "qwen-guard"

orchestrator:
  content_preparers:
    - plugin: guard-llm
      action: check
      arg_key: text
      guard: true
      fail_open: false
```
