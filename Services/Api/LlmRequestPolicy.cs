using System;
using System.Collections.Generic;
using NetworkMonitor.Objects;

namespace NetworkMonitor.LLM.Services;

/// <summary>
/// The exact request fields that should be sent to a provider. The logical
/// settings come from expert appsettings or the user's BYOK configuration; this
/// type is the provider/model-specific result.
/// </summary>
public sealed record LlmRequestSettings
{
    public string? ReasoningEffort { get; init; }
    public double? Temperature { get; init; }
    public double? TopP { get; init; }
    public bool SendResponseFormatText { get; init; } = true;
    public bool UseMaxCompletionTokens { get; init; }
    /// <summary>Optional DeepSeek thinking mode: "enabled" or "disabled".</summary>
    public string? ThinkingType { get; init; }
}

/// <summary>
/// Maps one logical reasoning level and optional sampling values onto the wire
/// format of the selected provider/model. All provider quirks live here so the
/// HTTP APIs stay generic.
/// </summary>
public static class LlmRequestPolicy
{
    public static LlmRequestSettings Resolve(
        HuggingFaceProvider provider,
        string? modelId,
        bool hasTools,
        string? reasoningEffort,
        double? temperature,
        double? topP)
    {
        var model = modelId?.Trim() ?? "";
        var effort = LlmReasoningEfforts.IsExplicit(reasoningEffort)
            ? LlmReasoningEfforts.Normalize(reasoningEffort)
            : null;

        // Anthropic's OpenAI compatibility layer rejects temperature,
        // response_format and reasoning_effort. Native thinking control is not
        // exposed through that layer.
        if (provider == HuggingFaceProvider.Anthropic)
        {
            return new LlmRequestSettings
            {
                ReasoningEffort = null,
                Temperature = null,
                TopP = null,
                SendResponseFormatText = false,
                UseMaxCompletionTokens = false
            };
        }

        var useMaxCompletionTokens = provider is HuggingFaceProvider.OpenAI or HuggingFaceProvider.OpenRouter;
        string? thinkingType = null;

        switch (provider)
        {
            case HuggingFaceProvider.OpenAI:
            case HuggingFaceProvider.OpenRouter:
                if (IsOpenAiLuna(model))
                {
                    // GPT-6 Luna supports Chat Completions function calling
                    // only with reasoning disabled.
                    if (hasTools && string.IsNullOrEmpty(effort))
                    {
                        effort = LlmReasoningEfforts.None;
                    }
                }
                else if (IsOpenAiSol(model) &&
                         string.Equals(effort, LlmReasoningEfforts.None, StringComparison.Ordinal))
                {
                    // GPT-6.2 Sol rejects reasoning_effort=none.
                    effort = LlmReasoningEfforts.Medium;
                }

                if (IsOpenAiReasoningModel(model))
                {
                    // OpenAI reasoning models use their own default sampling and
                    // reject or ignore non-default temperature/top_p.
                    temperature = null;
                    topP = null;
                }
                break;

            case HuggingFaceProvider.DeepSeek:
                (effort, thinkingType) = MapDeepSeek(effort);
                break;

            case HuggingFaceProvider.Google:
                effort = MapGemini(effort);
                break;

            case HuggingFaceProvider.Groq:
                effort = MapRange(effort, allowNone: false, highest: LlmReasoningEfforts.High);
                break;

            case HuggingFaceProvider.Xai:
                effort = MapRange(effort, allowNone: false, highest: LlmReasoningEfforts.XHigh);
                break;

            default:
                // Mistral, Together, Novita and generic OpenAI-compatible
                // endpoints receive the explicit value as-is. Auto remains null
                // so the model keeps its own default.
                break;
        }

        return new LlmRequestSettings
        {
            ReasoningEffort = effort,
            Temperature = temperature,
            TopP = topP,
            SendResponseFormatText = true,
            UseMaxCompletionTokens = useMaxCompletionTokens,
            ThinkingType = thinkingType
        };
    }

    /// <summary>
    /// Writes the resolved settings onto an OpenAI-compatible request dictionary.
    /// </summary>
    public static void ApplyTo(Dictionary<string, object?> payload, LlmRequestSettings settings)
    {
        if (!string.IsNullOrEmpty(settings.ReasoningEffort))
        {
            payload["reasoning_effort"] = settings.ReasoningEffort;
        }

        if (settings.Temperature.HasValue)
        {
            payload["temperature"] = settings.Temperature.Value;
        }

        if (settings.TopP.HasValue)
        {
            payload["top_p"] = settings.TopP.Value;
        }

        if (settings.SendResponseFormatText)
        {
            payload["response_format"] = new { type = "text" };
        }

        if (!string.IsNullOrEmpty(settings.ThinkingType))
        {
            payload["thinking"] = new { type = settings.ThinkingType };
        }
    }

    private static bool IsOpenAiLuna(string model)
    {
        return model.StartsWith("gpt-6-luna", StringComparison.OrdinalIgnoreCase) ||
               model.StartsWith("openai/gpt-6-luna", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsOpenAiSol(string model)
    {
        return model.StartsWith("gpt-6.2-sol", StringComparison.OrdinalIgnoreCase) ||
               model.StartsWith("openai/gpt-6.2-sol", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsOpenAiReasoningModel(string model)
    {
        var normalized = model.StartsWith("openai/", StringComparison.OrdinalIgnoreCase)
            ? model["openai/".Length..]
            : model;

        return normalized.StartsWith("gpt-5", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith("gpt-6", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith("o1", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith("o3", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith("o4", StringComparison.OrdinalIgnoreCase);
    }

    private static (string? Effort, string? ThinkingType) MapDeepSeek(string? effort)
    {
        return effort switch
        {
            null => (null, null),
            LlmReasoningEfforts.None => (null, "disabled"),
            LlmReasoningEfforts.Low => (LlmReasoningEfforts.Low, "enabled"),
            LlmReasoningEfforts.Medium => (LlmReasoningEfforts.High, "enabled"),
            LlmReasoningEfforts.High => (LlmReasoningEfforts.High, "enabled"),
            LlmReasoningEfforts.XHigh => (LlmReasoningEfforts.Max, "enabled"),
            LlmReasoningEfforts.Max => (LlmReasoningEfforts.Max, "enabled"),
            _ => (null, null)
        };
    }

    private static string? MapGemini(string? effort)
    {
        return effort switch
        {
            null => null,
            LlmReasoningEfforts.None => LlmReasoningEfforts.Low,
            LlmReasoningEfforts.Max => LlmReasoningEfforts.XHigh,
            _ => effort
        };
    }

    private static string? MapRange(string? effort, bool allowNone, string highest)
    {
        return effort switch
        {
            null => null,
            LlmReasoningEfforts.None => allowNone ? LlmReasoningEfforts.None : LlmReasoningEfforts.Low,
            LlmReasoningEfforts.XHigh when string.Equals(highest, LlmReasoningEfforts.High, StringComparison.Ordinal) =>
                LlmReasoningEfforts.High,
            LlmReasoningEfforts.Max when string.Equals(highest, LlmReasoningEfforts.High, StringComparison.Ordinal) =>
                LlmReasoningEfforts.High,
            LlmReasoningEfforts.Max when string.Equals(highest, LlmReasoningEfforts.XHigh, StringComparison.Ordinal) =>
                LlmReasoningEfforts.XHigh,
            _ => effort
        };
    }
}
