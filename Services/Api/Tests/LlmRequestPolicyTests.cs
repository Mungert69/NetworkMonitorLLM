using NetworkMonitor.Objects;
using Xunit;

namespace NetworkMonitor.LLM.Services;

public class LlmRequestPolicyTests
{
    [Fact]
    public void Anthropic_OmitsUnsupportedFields()
    {
        var settings = LlmRequestPolicy.Resolve(
            HuggingFaceProvider.Anthropic,
            "claude-sonnet-5-5",
            hasTools: true,
            reasoningEffort: "high",
            temperature: 0.3,
            topP: 0.9);

        Assert.Null(settings.ReasoningEffort);
        Assert.Null(settings.Temperature);
        Assert.Null(settings.TopP);
        Assert.False(settings.SendResponseFormatText);
        Assert.False(settings.UseMaxCompletionTokens);
    }

    [Fact]
    public void OpenAiLuna_WithTools_DefaultsToNoReasoning()
    {
        var settings = LlmRequestPolicy.Resolve(
            HuggingFaceProvider.OpenAI,
            "gpt-6-luna",
            hasTools: true,
            reasoningEffort: "auto",
            temperature: 0.3,
            topP: 0.9);

        Assert.Equal(LlmReasoningEfforts.None, settings.ReasoningEffort);
        Assert.Null(settings.Temperature);
        Assert.Null(settings.TopP);
        Assert.True(settings.UseMaxCompletionTokens);
    }

    [Fact]
    public void OpenAiLuna_WithoutTools_UsesModelDefault()
    {
        var settings = LlmRequestPolicy.Resolve(
            HuggingFaceProvider.OpenAI,
            "gpt-6-luna",
            hasTools: false,
            reasoningEffort: "auto",
            temperature: 0.3,
            topP: 0.9);

        Assert.Null(settings.ReasoningEffort);
    }

    [Fact]
    public void OpenAiSol_NoneIsMappedToMedium()
    {
        var settings = LlmRequestPolicy.Resolve(
            HuggingFaceProvider.OpenAI,
            "gpt-6.2-sol",
            hasTools: true,
            reasoningEffort: "none",
            temperature: 0.3,
            topP: 0.9);

        Assert.Equal(LlmReasoningEfforts.Medium, settings.ReasoningEffort);
    }

    [Fact]
    public void ExplicitReasoningWinsOverLunaToolDefault()
    {
        var settings = LlmRequestPolicy.Resolve(
            HuggingFaceProvider.OpenAI,
            "gpt-6-luna",
            hasTools: true,
            reasoningEffort: "high",
            temperature: null,
            topP: null);

        Assert.Equal(LlmReasoningEfforts.High, settings.ReasoningEffort);
    }

    [Theory]
    [InlineData("none", null, "disabled")]
    [InlineData("low", "low", "enabled")]
    [InlineData("medium", "high", "enabled")]
    [InlineData("high", "high", "enabled")]
    [InlineData("xhigh", "max", "enabled")]
    [InlineData("max", "max", "enabled")]
    [InlineData("auto", null, null)]
    public void DeepSeek_MapsLogicalEffort(string input, string? expectedEffort, string? expectedThinking)
    {
        var settings = LlmRequestPolicy.Resolve(
            HuggingFaceProvider.DeepSeek,
            "deepseek-flash",
            hasTools: true,
            reasoningEffort: input,
            temperature: 0.3,
            topP: 0.9);

        Assert.Equal(expectedEffort, settings.ReasoningEffort);
        Assert.Equal(expectedThinking, settings.ThinkingType);
        Assert.Equal(0.3, settings.Temperature);
        Assert.Equal(0.9, settings.TopP);
    }

    [Fact]
    public void Gemini_MapsNoneAndMax()
    {
        var none = LlmRequestPolicy.Resolve(
            HuggingFaceProvider.Google, "gemini-4-hydrogen", true, "none", 0.3, null);
        var max = LlmRequestPolicy.Resolve(
            HuggingFaceProvider.Google, "gemini-4-hydrogen", true, "max", 0.3, null);

        Assert.Equal(LlmReasoningEfforts.Low, none.ReasoningEffort);
        Assert.Equal(LlmReasoningEfforts.XHigh, max.ReasoningEffort);
    }

    [Fact]
    public void GenericProvider_PassesExplicitValues()
    {
        var settings = LlmRequestPolicy.Resolve(
            HuggingFaceProvider.Novita,
            "deepseek/deepseek-v4.1-flash",
            hasTools: true,
            reasoningEffort: "high",
            temperature: 0.3,
            topP: 0.9);

        Assert.Equal(LlmReasoningEfforts.High, settings.ReasoningEffort);
        Assert.Equal(0.3, settings.Temperature);
        Assert.Equal(0.9, settings.TopP);
        Assert.False(settings.UseMaxCompletionTokens);
        Assert.True(settings.SendResponseFormatText);
    }
}
