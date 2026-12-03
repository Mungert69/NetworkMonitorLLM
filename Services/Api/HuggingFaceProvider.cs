// File: Services/Api/HuggingFaceProvider.cs
using System;

namespace NetworkMonitor.LLM.Services;

/// <summary>
/// Upstream providers that can be reached through the HuggingFace / OpenAI compatible HTTP API.
/// The provider decides which provider specific request fields are valid.
/// </summary>
public enum HuggingFaceProvider
{
    /// <summary>Provider could not be determined, no provider specific extras are sent.</summary>
    Unknown = 0,

    /// <summary>OpenAI (https://api.openai.com).</summary>
    OpenAI,

    /// <summary>OpenRouter (https://openrouter.ai). Supports provider routing preferences.</summary>
    OpenRouter,

    /// <summary>Novita AI (https://api.novita.ai). Does not accept the OpenRouter provider block.</summary>
    Novita,

    /// <summary>Anthropic Claude via the OpenAI compatibility layer (https://api.anthropic.com/v1).</summary>
    Anthropic,

    /// <summary>Hugging Face inference endpoints (https://huggingface.co / api-inference).</summary>
    HuggingFace
}

/// <summary>
/// Resolves which upstream provider is used for a HuggingFace style request and
/// exposes the capabilities of that provider.
/// </summary>
public static class HuggingFaceProviderResolver
{
    public const string Auto = "Auto";

    /// <summary>
    /// Resolve the provider. An explicit configured value always wins, otherwise the
    /// provider is detected from the API url.
    /// </summary>
    public static HuggingFaceProvider Resolve(string? configuredProvider, string? apiUrl)
    {
        var configured = ParseProvider(configuredProvider);
        if (configured.HasValue)
        {
            return configured.Value;
        }

        return DetectFromUrl(apiUrl);
    }

    /// <summary>
    /// OpenRouter accepts a "provider" block used to steer provider routing.
    /// Other providers reject the unknown field, so it must only be sent to OpenRouter.
    /// </summary>
    public static bool SupportsProviderRouting(HuggingFaceProvider provider)
    {
        return provider == HuggingFaceProvider.OpenRouter;
    }

    /// <summary>
    /// Anthropic's compatibility layer rejects temperature values below 1 on
    /// Claude 4.7 and later, so the field must be omitted entirely.
    /// </summary>
    public static bool SupportsTemperature(HuggingFaceProvider provider)
    {
        return provider != HuggingFaceProvider.Anthropic;
    }

    /// <summary>
    /// Anthropic only accepts response_format json_schema with strict=true.
    /// The generic { type = "text" } field returns a 400, so omit it.
    /// </summary>
    public static bool SupportsResponseFormatText(HuggingFaceProvider provider)
    {
        return provider != HuggingFaceProvider.Anthropic;
    }

    /// <summary>
    /// Anthropic ignores reasoning_effort, so do not send the field.
    /// </summary>
    public static bool SupportsReasoningEffort(HuggingFaceProvider provider)
    {
        return provider != HuggingFaceProvider.Anthropic;
    }

    /// <summary>
    /// OpenAI's GPT-6 Luna supports Chat Completions function calling only when
    /// reasoning_effort is "none". When the expert has not configured a thinking
    /// level, force "none" so tool calls keep working. OpenRouter may route to the
    /// same model, so it gets the same default.
    /// </summary>
    public static bool RequiresNoReasoningEffortForChatTools(HuggingFaceProvider provider, string? modelId)
    {
        if (string.IsNullOrWhiteSpace(modelId))
        {
            return false;
        }

        var model = modelId.Trim();
        return provider switch
        {
            HuggingFaceProvider.OpenAI => model.StartsWith("gpt-6-luna", StringComparison.OrdinalIgnoreCase),
            HuggingFaceProvider.OpenRouter => model.StartsWith("openai/gpt-6-luna", StringComparison.OrdinalIgnoreCase),
            _ => false
        };
    }

    public static string Describe(HuggingFaceProvider provider)
    {
        return provider switch
        {
            HuggingFaceProvider.OpenAI => "OpenAI",
            HuggingFaceProvider.OpenRouter => "OpenRouter",
            HuggingFaceProvider.Novita => "Novita",
            HuggingFaceProvider.Anthropic => "Anthropic",
            HuggingFaceProvider.HuggingFace => "HuggingFace",
            _ => "Unknown"
        };
    }

    private static HuggingFaceProvider? ParseProvider(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var trimmed = value.Trim();
        if (trimmed.Equals(Auto, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (trimmed.Equals("OpenRouter", StringComparison.OrdinalIgnoreCase))
        {
            return HuggingFaceProvider.OpenRouter;
        }

        if (trimmed.Equals("OpenAI", StringComparison.OrdinalIgnoreCase))
        {
            return HuggingFaceProvider.OpenAI;
        }

        if (trimmed.Equals("Novita", StringComparison.OrdinalIgnoreCase))
        {
            return HuggingFaceProvider.Novita;
        }

        if (trimmed.Equals("Anthropic", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("Claude", StringComparison.OrdinalIgnoreCase))
        {
            return HuggingFaceProvider.Anthropic;
        }

        if (trimmed.Equals("HuggingFace", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("Hugging Face", StringComparison.OrdinalIgnoreCase))
        {
            return HuggingFaceProvider.HuggingFace;
        }

        if (trimmed.Equals("Unknown", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("None", StringComparison.OrdinalIgnoreCase))
        {
            return HuggingFaceProvider.Unknown;
        }

        return null;
    }

    private static HuggingFaceProvider DetectFromUrl(string? apiUrl)
    {
        if (string.IsNullOrWhiteSpace(apiUrl))
        {
            return HuggingFaceProvider.Unknown;
        }

        if (!Uri.TryCreate(apiUrl, UriKind.Absolute, out var uri))
        {
            // Fall back to a simple host match for urls that are not valid absolute uris.
            var lowered = apiUrl.ToLowerInvariant();
            if (lowered.Contains("openrouter.ai")) return HuggingFaceProvider.OpenRouter;
            if (lowered.Contains("api.openai.com")) return HuggingFaceProvider.OpenAI;
            if (lowered.Contains("novita.ai")) return HuggingFaceProvider.Novita;
            if (lowered.Contains("api.anthropic.com") || lowered.Contains("anthropic.com")) return HuggingFaceProvider.Anthropic;
            if (lowered.Contains("huggingface.co") || lowered.Contains("api-inference")) return HuggingFaceProvider.HuggingFace;
            return HuggingFaceProvider.Unknown;
        }

        var host = uri.Host.ToLowerInvariant();
        if (host.Equals("openrouter.ai", StringComparison.Ordinal) || host.EndsWith(".openrouter.ai", StringComparison.Ordinal))
        {
            return HuggingFaceProvider.OpenRouter;
        }

        if (host.Equals("api.openai.com", StringComparison.Ordinal) ||
            host.EndsWith(".openai.com", StringComparison.Ordinal))
        {
            return HuggingFaceProvider.OpenAI;
        }

        if (host.Equals("novita.ai", StringComparison.Ordinal) || host.EndsWith(".novita.ai", StringComparison.Ordinal))
        {
            return HuggingFaceProvider.Novita;
        }

        if (host.Equals("api.anthropic.com", StringComparison.Ordinal) ||
            host.EndsWith(".anthropic.com", StringComparison.Ordinal))
        {
            return HuggingFaceProvider.Anthropic;
        }

        if (host.Equals("huggingface.co", StringComparison.Ordinal) || host.EndsWith(".huggingface.co", StringComparison.Ordinal))
        {
            return HuggingFaceProvider.HuggingFace;
        }

        if (uri.AbsolutePath.Contains("api-inference", StringComparison.OrdinalIgnoreCase))
        {
            return HuggingFaceProvider.HuggingFace;
        }

        return HuggingFaceProvider.Unknown;
    }
}
