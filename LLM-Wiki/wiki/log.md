# Wiki Log

## [2026-08-06] seed | NetworkMonitorLLM repository

Initialized the wiki structure and seeded architecture, component, and concept
pages from the repository README and selected implementation documentation.

## [2026-08-06] ingest | repository-wide source corpus

Defined the repository as the authoritative source corpus, explicitly excluded
`LLM-Wiki/`, and expanded the wiki across host composition, messaging/session
control, API adapters, local runtime, tooling, prompt cache, model formats, and
deployment assets.

## [2026-08-06] maintenance | GitHub Wiki navigation

Updated the generated-page convention to use GitHub Wiki's filename-based page
routes. Pages stay organized in local folders, while published links use each
unique filename without its local folder path.

## [2026-11-17] ingest | upstream provider detection

Documented Hugging Face upstream provider resolution (`LlmHfProvider`, `Auto`
detection from `LlmHFUrl`) and the OpenRouter-only provider routing block in
the API adapters page.

## [2026-12-16] ingest | tool-call finish reasons and XML repair

Updated the tool-calling concept with tolerant XML fallback parsing, native
structured tool preference, preserved `length`/`content_filter` finish reasons,
truncation handling for primary versus system LLM calls, and AgentFlow
output-budget guidance.
