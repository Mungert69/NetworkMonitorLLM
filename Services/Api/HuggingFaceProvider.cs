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

    /// <summary>DeepSeek (https://api.deepseek.com).</summary>
    DeepSeek,

    /// <summary>Google Gemini OpenAI compatibility endpoint.</summary>
    Google,

    /// <summary>Groq (https://api.groq.com).</summary>
    Groq,

    /// <summary>xAI / Grok (https://api.x.ai).</summary>
    Xai,

    /// <summary>Mistral (https://api.mistral.ai).</summary>
    Mistral,

    /// <summary>Together AI (https://api.together.xyz).</summary>
    Together,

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

    public static string Describe(HuggingFaceProvider provider)
    {
        return provider switch
        {
            HuggingFaceProvider.OpenAI => "OpenAI",
            HuggingFaceProvider.OpenRouter => "OpenRouter",
            HuggingFaceProvider.Novita => "Novita",
            HuggingFaceProvider.Anthropic => "Anthropic",
            HuggingFaceProvider.DeepSeek => "DeepSeek",
            HuggingFaceProvider.Google => "Google",
            HuggingFaceProvider.Groq => "Groq",
            HuggingFaceProvider.Xai => "xAI",
            HuggingFaceProvider.Mistral => "Mistral",
            HuggingFaceProvider.Together => "Together",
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

        if (trimmed.Equals("DeepSeek", StringComparison.OrdinalIgnoreCase))
        {
            return HuggingFaceProvider.DeepSeek;
        }

        if (trimmed.Equals("Google", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("Gemini", StringComparison.OrdinalIgnoreCase))
        {
            return HuggingFaceProvider.Google;
        }

        if (trimmed.Equals("Groq", StringComparison.OrdinalIgnoreCase))
        {
            return HuggingFaceProvider.Groq;
        }

        if (trimmed.Equals("xAI", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("Xai", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("Grok", StringComparison.OrdinalIgnoreCase))
        {
            return HuggingFaceProvider.Xai;
        }

        if (trimmed.Equals("Mistral", StringComparison.OrdinalIgnoreCase))
        {
            return HuggingFaceProvider.Mistral;
        }

        if (trimmed.Equals("Together", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("Together AI", StringComparison.OrdinalIgnoreCase))
        {
            return HuggingFaceProvider.Together;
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
            if (lowered.Contains("api.deepseek.com") || lowered.Contains("deepseek.com")) return HuggingFaceProvider.DeepSeek;
            if (lowered.Contains("generativelanguage.googleapis.com")) return HuggingFaceProvider.Google;
            if (lowered.Contains("api.groq.com")) return HuggingFaceProvider.Groq;
            if (lowered.Contains("api.x.ai") || lowered.Contains("x.ai")) return HuggingFaceProvider.Xai;
            if (lowered.Contains("api.mistral.ai") || lowered.Contains("mistral.ai")) return HuggingFaceProvider.Mistral;
            if (lowered.Contains("api.together.xyz") || lowered.Contains("together.xyz")) return HuggingFaceProvider.Together;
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

        if (host.Equals("api.deepseek.com", StringComparison.Ordinal) ||
            host.EndsWith(".deepseek.com", StringComparison.Ordinal))
        {
            return HuggingFaceProvider.DeepSeek;
        }

        if (host.Equals("generativelanguage.googleapis.com", StringComparison.Ordinal))
        {
            return HuggingFaceProvider.Google;
        }

        if (host.Equals("api.groq.com", StringComparison.Ordinal) ||
            host.EndsWith(".groq.com", StringComparison.Ordinal))
        {
            return HuggingFaceProvider.Groq;
        }

        if (host.Equals("api.x.ai", StringComparison.Ordinal) ||
            host.EndsWith(".x.ai", StringComparison.Ordinal))
        {
            return HuggingFaceProvider.Xai;
        }

        if (host.Equals("api.mistral.ai", StringComparison.Ordinal) ||
            host.EndsWith(".mistral.ai", StringComparison.Ordinal))
        {
            return HuggingFaceProvider.Mistral;
        }

        if (host.Equals("api.together.xyz", StringComparison.Ordinal) ||
            host.EndsWith(".together.xyz", StringComparison.Ordinal))
        {
            return HuggingFaceProvider.Together;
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
