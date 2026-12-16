---
title: Tool Calling Formats
kind: concept
updated: 2026-12-16
sources: [README.md, Services/Api/ChatResponseBuilder.cs, Services/Api/HuggingFaceApi.cs, Services/Factory/OpenAIRunner.cs, Services/TokenBroadcasters/TokenBroadcasterBase.cs]
---

# Tool Calling Formats

## Summary

The service supports native structured tool calls plus XML and JSON model
output formats for content-based function calls. `MLParams.XmlFunctionParsing`
selects the prompt footer and fallback parser for content-based calls.

## Details

In XML mode, models emit `function_call` blocks containing parameters; the
base token broadcaster extracts them and serializes parameters to JSON. XML
mode remains a first-class path for models that handle complex or large
arguments better in XML than escaped JSON. `ParseInputForXml` tolerates common
malformed output, including mismatched parameter closing tags,
empty parameter blocks, and invalid inner parameter XML via a tolerant
element-extraction fallback. In JSON mode, model-specific token broadcasters
extract the function name and arguments, including sanitation or repair when
necessary.

OpenAI response handling applies XML parsing when enabled; Hugging Face
handling prefers structured tool calls and otherwise uses the configured XML
or JSON fallback. When `LlmHfSupportsFunctionCalling` and
`XmlFunctionParsing` are both true, native tools are sent and the XML footer is
also appended, so some models may choose XML content over native tool calls.

`ChatResponseBuilder` preserves provider `finish_reason` values `length` and
`content_filter` instead of rewriting them to `stop` or `tool_calls`, and skips
content function-call parsing for truncated or filtered responses. The
Hugging Face streaming path captures the final finish reason. `OpenAIRunner`
does not execute partial tool calls from truncated responses. Primary chat gets
a truncation/filter notice; system/AgentFlow LLM calls return `ResultSuccess=false`
with an explicit message including the finish reason and response-token limit.
AgentFlow authoring guidance makes raw output allowed while warning that large
raw outputs consume response tokens and may need bounded slices, pagination, or
summaries.

## Relationships

- [components/tool-builders](https://github.com/Mungert69/NetworkMonitorLLM/wiki/tool-builders) defines the tools exposed to the model.
- [architecture](https://github.com/Mungert69/NetworkMonitorLLM/wiki/architecture) shows where response parsing occurs.

## Sources

- [sources/repository-overview](https://github.com/Mungert69/NetworkMonitorLLM/wiki/repository-overview)
- `../../../README.md`
- `../../../Services/Api/ChatResponseBuilder.cs`
- `../../../Services/Api/HuggingFaceApi.cs`
- `../../../Services/Factory/OpenAIRunner.cs`
- `../../../Services/TokenBroadcasters/TokenBroadcasterBase.cs`
