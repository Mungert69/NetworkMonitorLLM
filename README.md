
---

## NetworkMonitorLLM

RabbitMQ session and query routes use a separate LLM HMAC trust domain. The operation
and target rules are maintained centrally in the shared
[message security policy](../NetworkMonitorLib/Objects/Repository/README.md), and the
listener rejects messages that are not registered for LLM HMAC.

# A Quantum Network Monitor Service Component

## Deployment environment

LLM publishing scripts use `/home/mahadeva/code/securefiles/llm-env`, not the
shared `domain-env`. Populate it with the LLM's required non-Rabbit secrets and
set `RabbitPassword` to the password for the `userllm` RabbitMQ account.

# High-Level Purpose

This codebase implements a **modular**, **multi-backend** Large Language Model (LLM) orchestration and chat system, designed for **network monitoring**, **security**, and **automation** tasks. It supports:

* Multiple LLM providers (OpenAI, HuggingFace, local LLMs via `llama.cpp`, etc.)
* Function/tool calling
* Session management
* Integration with a message queue (RabbitMQ) for distributed operation

---

# Key Components and Flow

## 1. Session and Message Handling

* **`RabbitListener`**:
  Listens to RabbitMQ for incoming session start, user input, stop, and query result messages. It dispatches these to the LLM service layer.

* **`LLMService`**:
  Manages sessions, starts/stops LLM runners, routes user input to the correct LLM instance, and handles session history and result messaging.

## 2. LLM Runners and Factories

* **`LLMFactory`**:
  Creates and manages different types of LLM runners (OpenAI, HuggingFace, local/test LLMs), manages session histories, and handles load balancing.

* **`LLMProcessRunner`**:
  Manages local LLM processes (e.g., `llama.cpp`), including process lifecycle, input/output handling, and token broadcasting.

* **`OpenAIRunner`**:
  Handles OpenAI and HuggingFace chat completions (via flag), function/tool calls, and session history.

* **`ByokRunnerFactory`**:
  Builds an `OpenAIRunner` from the per-session `ByokLlmConfig` produced by
  `NetworkMonitorService`. The worker validates the provider against
  `ByokProviderCatalog`, rejects URLs outside the catalog, decrypts the key with
  `ByokEncryptKey`/`Crypto:Byok`, and clones `MLParams` so the user's model,
  token limits and request-tuning settings apply only to that session. Configure
  the same BYOK key material on the worker as on the backend. All catalogued
  providers are remote and require an API key; the worker sends it as a bearer
  token. Anthropic is reached through its OpenAI-compatibility endpoint, so the
  worker omits request fields that layer rejects (`temperature`,
  `response_format`, `reasoning_effort`).

### Request tuning

Request tuning uses one logical model instead of transport-specific settings:

```json
"LlmReasoningEffort": "auto",
"LlmTemperature": 0.3,
"LlmTopP": 1.0
```

- `LlmReasoningEffort`: `auto`, `none`, `low`, `medium`, `high`, `xhigh` or `max`.
- `LlmTemperature`: optional number; omitted when absent.
- `LlmTopP`: optional number; omitted when absent.

The old `LlmTemp`, `LlmThinking` and `LlmOpenAIThinking` keys are no longer read.
Use the new keys above instead.

`LlmRequestPolicy` maps those values to the fields the selected provider/model
actually accepts. For example:

- Anthropic omits `temperature`, `response_format` and `reasoning_effort`.
- OpenAI GPT-6 Luna uses `reasoning_effort: none` for Chat Completions tools.
- OpenAI GPT-6.2 Sol never receives `reasoning_effort: none`.
- DeepSeek maps the logical level to its `thinking` and `reasoning_effort` pair.
- OpenAI/OpenRouter use `max_completion_tokens`; other providers use `max_tokens`.

BYOK sessions take `ReasoningEffort`, `Temperature` and `TopP` from the user's
provider setup and apply them to that session. Formatting, function calling and
tool-role behaviour remain expert-owned.

---

# Model Selection and Provider Configuration

This service supports two main LLM modes that are selected per runner type and app settings:

## TurboLLM (OpenAI schema)

TurboLLM uses the OpenAI chat-completions schema via `OpenAIApi`.

Key settings:

```json
{
  "LlmUseHF": false,
  "LlmProvider": "OpenAI",
  "LlmGptModel": "gpt-6-luna",
  "LlmReasoningEffort": "auto",
  "LlmTemperature": 0.3,
  "LlmTopP": 1.0,
  "GptModelVersion": "gpt",
  "OpenAIApiKey": ".env",
  "LlmOpenAIUrl": ""
}
```

Notes:

- If `LlmOpenAIUrl` is empty, the OpenAI SDK uses the default OpenAI base domain.
- If `LlmOpenAIUrl` is set, only its **base domain** is used (the path is ignored).
- `LlmReasoningEffort` is the single logical level used by all runners:
  `auto`, `none`, `low`, `medium`, `high`, `xhigh` or `max`.
  `LlmRequestPolicy` maps it to the provider/model-specific field.
- `LlmTemperature` and `LlmTopP` are optional. When absent they are omitted
  from the request so the provider/model default applies.
- GPT-6 Luna needs `reasoning_effort: none` for Chat Completions tool calls;
  the policy applies that automatically when the level is `auto`. GPT-6.2 Sol
  rejects `none`, so the policy maps it to `medium`.

## HugLLM (HF JSON schema)

HugLLM uses the HuggingFace/OpenRouter JSON schema via `HuggingFaceApi`.

Key settings:

```json
{
  "LlmUseHF": true,
  "LlmHFModelID": "deepseek/deepseek-v4.1-flash",
  "LlmHFKey": ".env:OPENROUTER_API_KEY",
  "LlmHFUrl": "https://openrouter.ai/api/v1/chat/completions",
  "LlmHFModelVersion": "llama_3.2",
  "LlmReasoningEffort": "auto",
  "LlmTemperature": 0.3,
  "LlmTopP": 1.0
}
```

Notes:

- `LlmHFUrl` is used to derive the **base domain** for the HTTP client.
- `LlmHFModelID` must be a model ID accepted by the HF/OpenRouter endpoint.
- `LlmReasoningEffort`, `LlmTemperature` and `LlmTopP` use the same logical
  settings as TurboLLM; `LlmRequestPolicy` adapts them to the upstream provider.
- Set `LlmHFKey` to `.env:VARIABLE_NAME` to read any named secret from the
  configured `.env` file or process environment. `.env` remains supported and
  reads an environment variable named `LlmHFKey` for backwards compatibility.

### Upstream provider detection

The HuggingFace style API talks to several OpenAI compatible upstream providers.
They accept different request fields, so the provider is resolved once at start up:

- `LlmHfProvider` (optional) forces the provider: `OpenAI`, `OpenRouter`,
  `Novita`, `Anthropic`, `DeepSeek`, `Google`, `Groq`, `xAI`, `Mistral`,
  `Together`, `HuggingFace`, `Unknown` or `Auto` (default).
- When `Auto` is used (or the setting is missing) the provider is detected from
  the host of `LlmHFUrl`.

The resolved provider drives `LlmRequestPolicy`, which decides which reasoning,
sampling and response-format fields are sent. It also decides whether the
OpenRouter routing block (`"provider": { "sort": "price" }`) is included; that
block is only sent to OpenRouter because other providers reject the unknown
field.

## Provider Routing

Runner selection is fixed in code:

- `TurboLLM` → `OpenAIRunner(useHF=false)` → provider from `LlmProvider`
- `HugLLM` → `OpenAIRunner(useHF=true)` → provider forced to `HuggingFace`

The `LlmProvider` field supports:

```text
OpenAI | HuggingFace | OpenAIRabbit | HuggingFaceRabbit
```

`appsettings-eu-timesfm.json` currently uses `HuggingFaceRabbit` while the other EU configs use `OpenAI`.

## Tool Calling IDs

Some providers require short alphanumeric tool-call IDs. Configure:

```json
{
  "LlmToolCallIdLength": 9,
  "LlmToolCallIdPrefix": ""
}
```

`LlmHfSupportsFunctionCalling` controls whether tools are sent as native structured tool calls. Set it to `false` to embed tool definitions in the prompt and fall back to JSON/XML content parsing.

When `LlmHfSupportsFunctionCalling` is `true` and `XmlFunctionParsing` is also `true`, the request sends native tools **and** appends the XML prompt footer. Choose that combination deliberately: some models then follow the XML footer and emit content-based XML instead of native `tool_calls`.

---

## 3. Function/Tool Calling

* **`ToolsBuilderBase` & Derived Builders**:
  Define tools/functions for expert domains like Security, Penetration, Quantum, Search, CmdProcessor, etc., including their parameters and system prompts.
  A dedicated Connect expert manages periodic connect types (not one-off commands) using `add_connect`, `delete_connect`, `get_connect_list`, and `get_connect_source_code`.

* **`TokenBroadcasterBase` & Derived**:
  Parses LLM output for function calls (JSON or XML), sanitizes/repairs output, and broadcasts tokens/chunks to the response processor.

### Function call formats (XML vs JSON)

The project supports two function-call output formats, toggled by `MLParams.XmlFunctionParsing`. This influences both the prompt footer (what the model is asked to emit) and the parsing path used for tool calls.

**XML format**
* The model is instructed to emit `<function_call name="..."><parameters>...</parameters></function_call>` blocks.
* XML mode remains a first-class path for models that handle complex or large arguments better in XML than escaped JSON. Native structured tool calls are still preferred when the provider returns them.
* Parsing is done by `TokenBroadcasterBase.ParseInputForXml`, which:
  * Extracts XML blocks with regex (double or single quotes).
  * Tolerates common malformed output: mismatched parameter tags such as `</parameter>` for `</parameters>`, empty parameter blocks, and invalid inner parameter XML via a tolerant element-extraction fallback.
  * Converts the `<parameters>` XML to JSON (`SerializeXmlNode`) and adds `args_escaped=false`.
  * Returns `(json, functionName)` tuples.

**JSON format**
* The model is instructed to emit JSON tool-call objects or model-specific wrappers.
* Parsing is model-specific via `TokenBroadcaster*` classes (e.g., `TokenBroadcasterFunc_3_1`, `TokenBroadcasterFunc_3_2`, `TokenBroadcasterPhi_4`, `TokenBroadcasterGemma_3`, `TokenBroadcasterXlam2`, `TokenBroadcasterLFM_2`).
* These parsers extract function name + arguments and repair/sanitize JSON via `JsonSanitizer`.

**Where parsing is applied**
* For OpenAI responses, XML parsing is applied in `ChatResponseBuilder.BuildResponseFromOpenAI` when `XmlFunctionParsing=true`.
* For HuggingFace responses, `ChatResponseBuilder.BuildResponse` prefers structured tool calls if present; otherwise it falls back to XML/JSON parsing based on `XmlFunctionParsing`.

### Completion finish reasons and truncation

* `ChatResponseBuilder` preserves provider `finish_reason` values `length` and `content_filter`. It does not rewrite them to `stop` or `tool_calls`, and it skips content-based function-call parsing for truncated or filtered responses.
* The HuggingFace streaming path captures the final streamed `finish_reason` instead of always synthesizing `stop`.
* `OpenAIRunner` checks `length`/`content_filter` before executing tool calls, so partial tool calls from a truncated response are never run.
* For primary chat, a `length` or `content_filter` response produces the user-facing truncation/filter notice.
* For system/AgentFlow LLM calls, truncation returns a failed result (`ResultSuccess=false`) with a message that includes `finish_reason` and the response-token limit, rather than returning partial content as a successful node output.
* Empty `stop` completions are retried once in `OpenAIRunner` before returning an error; blank assistant messages are never persisted.

AgentFlow authoring prompts (`AgentFlowExpertToolsBuilder`) also include output-contract and response-budget guidance: raw tool output is allowed, but large raw outputs consume the node's response tokens and may need bounded slices, pagination/`number_lines`, summaries, or splitting across nodes.

## 4. Response Processing

* **`LLMResponseProcessor`**:
  Handles LLM output, function call tracking, chunked output, error handling, and publishes results to RabbitMQ.

## 5. RAG (Retrieval-Augmented Generation) Integration

* **`QueryCoordinator`**:
  Manages RAG queries, caching, and injecting results into chat history as system messages.

## 6. Resource Management

* **`CpuUsageMonitor`**:
  Monitors system CPU/memory and provides recommendations for local LLM resource allocation.

## 7. Audio Generation

* **`AudioGenerator`**:
  Converts LLM responses to audio using an external API, chunking long responses when needed.

---

# Typical Flow Diagram

```mermaid
flowchart TD
    subgraph User Interaction
        A["User Input"] --> B["RabbitListener"]
    end
    B --> C["LLMService"]
    C --> D{"Session Exists?"}
    D -- No --> E["LLMFactory.CreateRunner"]
    D -- Yes --> F["Get Runner"]
    E & F --> G["LLMRunner: OpenAI / HF / Process"]
    G --> H["TokenBroadcaster"]
    H --> I["LLMResponseProcessor"]
    I --> J["RabbitMQ: Output / Function / Timeout"]
    J --> K["Frontend / Consumer"]
    G -->|RAG| L["QueryCoordinator"]
    L --> H
```

---

# Key Features

* **Multi-LLM Support**: OpenAI, HuggingFace, and local LLMs
* **Function Calling**: Structured tool/function calls with robust parsing and error handling
* **Session Management**: Isolated history, state, and runner per session
* **RAG Integration**: Supports retrieval-augmented generation for context injection
* **Resource Awareness**: Adaptive to local system resource usage
* **Audio Output**: Optional text-to-speech response generation
* **Extensible Tools**: Easily add expert tools via builder classes

---

# Example Use Case

1. User sends a network scan request.
2. `RabbitListener` receives the message and forwards it to `LLMService`.
3. `LLMService` ensures a session/runner exists and routes input.
4. The runner (e.g., `OpenAIRunner`) builds a prompt and possibly calls a tool (e.g., `run_nmap`).
5. `TokenBroadcaster` parses the function call output.
6. `LLMResponseProcessor` tracks and completes the function call.
7. Results are sent back via RabbitMQ and optionally converted to audio.

---

# Extending the System

* **Add a new LLM**: Implement a new runner and register it in `LLMFactory`.
* **Add a new tool/expert**: Create a new `ToolsBuilder` and plug it into the relevant runner.
* **Add new message types**: Extend `RabbitListener` and `LLMService`.

## Connect expert N-shot
The connect expert uses a separate N-shot flow to reflect periodic connect behavior and the `{ConnectType}Connect` class pattern. Custom endpoint names must omit `Connect` and must not reuse built-in names.

The shared contract is `NetConnect.Measurement`, an immutable `EndpointMeasurementMetadata` record. `MeasurementAnalysisTemplates.Duration` describes elapsed milliseconds; `Metric` describes physical values and supplies analysis guidance. Physical readings use `stored sample * Scale + Offset`; successful encoded samples range from 0 to 65534, with 65535 reserved for failure. Timing ratings are optional and only apply to genuine duration measurements in milliseconds.

`Services/ToolsBuilders/NShots/NShotPromptFactory.cs` contains TCP probe, API health, TLS scan and signed supply-voltage examples. `ConnectExpertToolsBuilder.cs` supplies the matching base API and metadata reference. `ConnectTools.cs` reinforces the contract in the add-connect schema. Run `dotnet test NetworkMonitorLLM.csproj --no-restore -p:IsTestProject=true --filter FullyQualifiedName~ConnectExpertStatusContractTests` to validate the prompt and compile all examples against the current shared library.

---

# History Display Names

By default, history display payloads (`<history-display-name>...`) are only emitted by the user-facing service (defaults to `monitor`). You can override this in config:

```json
{
  "UserFacingServiceId": "monitor"
}
```

To request history display names for another service without changing the frontend, send a control message:

```
<|GET_HISTORY_DISPLAY|>cmdprocessor
```

If no service ID is provided, the server uses `UserFacingServiceId`.

## History Persistence and TestLLM Affinity

History storage depends on the runner type:

- **TurboLLM and HugLLM** use Redis. Their saved conversation can be read by
  another service because those runners send their chat history to an API on
  each request.
- **TestLLM** uses the Hugging Face Space storage bucket at
  `/data/networkmonitor/sessions` (override with `LOCAL_LLM_SESSION_PATH`).
  Each saved record contains both the frontend display history and the exact
  local llama.cpp conversation context required to restore the session after a
  process or container restart. TestLLM records are deliberately not read from
  or written to Redis.

The normal history-list and delete controls work for TestLLM through the same
session-management flow as the API runners. To resume a saved TestLLM session,
the frontend must first send its normal `StartProcess` request using the saved
request-session ID, then send `<|REPLAY_HISTORY|>` after the runner has
started. A TestLLM session must, however, be resumed and deleted through the
**same Space/server** that created it: another TestLLM server has a different
`/data` bucket and therefore cannot restore its local context. Cross-service
history requests are Redis-based and are consequently for TurboLLM/HugLLM
histories, not another Space's TestLLM sessions.

## Static Context Cache

The remote CacheHttp service stores only the static GGUF prompt-cache files.
Its key is derived from stable system-prompt content; per-session agent
location and device context are excluded so equivalent sessions reuse one
cache object. The actual agent/device information is still injected at runtime
for the local runner and remains part of the live conversation context.

---

# Agent Location in Prompts

Agent location is injected into prompts for the primary LLM:

- **OpenAI/HF runners**: the last location is inferred from history when available. If the current location is new (or the first seen), a one-time system message is appended before the next user message, e.g. “User changed agent location from A to B…”.
- **Local/Test runner**: a one-time system message is queued at session start with the initial agent location.

Only the primary LLM is auto-informed; experts receive the location only if the primary includes `agent_location` when calling them.

---

# Summary

This codebase is a **robust**, **extensible** LLM orchestration platform for **network/security automation**, featuring:

* Multi-backend LLM support
* Advanced function calling
* Session isolation
* Distributed messaging via RabbitMQ
* Retrieval-augmented generation
* Audio output support

---

# Building

* When building make sure to have the NetworkMonitorLib available. Copy NetworkMonitorLib repo to ../NetworkMonitorLib . [NetworkMonitorLib](https://github.com/Mungert69/NetworkMonitorLib/blob/main/README.md)

---

## 🚀 Live Demo and Examples

Explore real-world examples of the system in action:

- 🔬 **ReadyForQuantum Demo (Hugging Face Space)**  
  Interactive demo showcasing quantum-aware network analysis and LLM-driven diagnostics. Uses NetworkMonitorLLM instances to drive the LLM experts and assistants.  
  [https://huggingface.co/spaces/Mungert/ReadyForQuantum](https://huggingface.co/spaces/Mungert/ReadyForQuantum)

- 🌐 **Official Project Site**  
  The Full Quantum Network Monitor Service in action.  
  [https://readyforquantum.com/?utm_source=github&utm_medium=referral&utm_campaign=readme](https://readyforquantum.com/?utm_source=github&utm_medium=referral&utm_campaign=networkmonitorllm_readme)
