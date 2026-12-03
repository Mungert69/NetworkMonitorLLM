using System;
using System.Collections.Generic;
using System.Threading;
using Betalgo.Ranul.OpenAI.Managers;
using Betalgo.Ranul.OpenAI.ObjectModels.RequestModels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NetworkMonitor.Coordinator;
using NetworkMonitor.Objects;
using NetworkMonitor.Objects.Byok;
using NetworkMonitor.Objects.ServiceMessage;
using NetworkMonitor.Utils;

namespace NetworkMonitor.LLM.Services;

/// <summary>
/// Creates an OpenAI-compatible runner from the per-session BYOK config. The
/// stored API key is decrypted here, in the worker process, and only lives in
/// the per-session MLParams clone passed to the runner.
/// </summary>
public class ByokRunnerFactory : LLMRunnerFactoryBase
{
    /// <summary>
    /// Validates the per-session BYOK config, decrypts the key and returns a
    /// per-session clone of the model parameters. Kept separate from runner
    /// construction so the validation and parameter mapping can be tested
    /// without building a full OpenAI runner.
    /// </summary>
    internal static MLParams BuildSessionParams(IServiceProvider serviceProvider, LLMServiceObj serviceObj)
    {
        var byok = serviceObj.Byok
            ?? throw new InvalidOperationException("A BYOK session was started without provider configuration.");
        if (!ByokProviderCatalog.TryGet(byok.Provider, out var provider))
        {
            throw new InvalidOperationException("Unsupported BYOK provider in the session configuration.");
        }
        if (!string.Equals(
                provider.ChatCompletionsUrl.TrimEnd('/'),
                byok.ChatCompletionsUrl.TrimEnd('/'),
                StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("The BYOK provider URL is not in the allowed provider catalog.");
        }

        var apiKey = string.Empty;
        if (provider.RequiresApiKey)
        {
            if (string.IsNullOrWhiteSpace(byok.EncryptedApiKey))
            {
                throw new InvalidOperationException("The BYOK session is missing an API key.");
            }

            var systemParams = serviceProvider.GetRequiredService<SystemParams>();
            var keyMaterial = systemParams.ByokEncryptKey;
            if (string.IsNullOrWhiteSpace(keyMaterial) ||
                string.Equals(keyMaterial, "Missing", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("BYOK is enabled but no ByokEncryptKey/Crypto:Byok key is configured.");
            }

            try
            {
                apiKey = AesOperation.DecryptString(keyMaterial, byok.EncryptedApiKey);
            }
            catch (Exception)
            {
                throw new InvalidOperationException("The BYOK API key could not be decrypted.");
            }
        }

        var byokParams = serviceProvider.GetRequiredService<MLParams>().Clone();

        // Only the endpoint, model and credentials belong to the BYOK session.
        // Formatting and capability settings (model version, XML parsing,
        // function calling, tool role, prompts, thinking, etc.) stay as the
        // expert configured them in appsettings.
        byokParams.LlmHFUrl = provider.ChatCompletionsUrl;
        byokParams.LlmHFModelID = string.IsNullOrWhiteSpace(byok.Model) ? provider.DefaultModel : byok.Model;
        byokParams.LlmHFKey = apiKey;

        // The user's BYOK session owns request tuning for their provider. Formatting,
        // function-calling and tool-role behaviour still come from the expert.
        byokParams.LlmReasoningEffort = LlmReasoningEfforts.Normalize(byok.ReasoningEffort);
        byokParams.LlmTemperature = byok.Temperature;
        byokParams.LlmTopP = byok.TopP;

        // The upstream provider decides which provider-specific request fields
        // are valid. Resolve it from the BYOK endpoint rather than inheriting
        // the expert's provider setting.
        byokParams.LlmHfProvider = "Auto";

        return byokParams;
    }

    public override ILLMRunner CreateRunner(IServiceProvider serviceProvider, LLMServiceObj serviceObj, SemaphoreSlim? runnerSemaphore, List<ChatMessage> history, ICpuUsageMonitor cpuUsageMonitor)
    {
        var byokParams = BuildSessionParams(serviceProvider, serviceObj);

        return new OpenAIRunner(
            serviceProvider.GetRequiredService<ILogger<OpenAIRunner>>(),
            serviceProvider.GetRequiredService<ILLMResponseProcessor>(),
            serviceProvider.GetRequiredService<OpenAIService>(),
            serviceProvider.GetRequiredService<SystemParams>(),
            byokParams,
            serviceObj,
            runnerSemaphore,
            serviceProvider.GetRequiredService<IAudioGenerator>(),
            true,
            history,
            serviceProvider.GetRequiredService<IQueryCoordinator>(),
            serviceProvider.GetRequiredService<IToolsBuilderFactory>());
    }
}
