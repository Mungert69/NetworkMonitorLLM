using System;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using System.Threading;
using System.Linq;
using Newtonsoft.Json;
using Newtonsoft.Json.Serialization;
using NetworkMonitor.LLM.Services;
using NetworkMonitor.Objects.ServiceMessage;
using NetworkMonitor.Objects;
using NetworkMonitor.Objects.Byok;
using NetworkMonitor.Coordinator;
using NetworkMonitor.Utils;
using NetworkMonitor.Utils.Helpers;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.DependencyInjection;
using Betalgo.Ranul.OpenAI.Managers;
using System.Collections.Generic;
using System.Collections.Concurrent;

using Betalgo.Ranul.OpenAI.ObjectModels.RequestModels;


namespace NetworkMonitor.LLM.Services;


// LLMProcessRunner.cs
public interface ILLMRunner
{
    Task StartProcess(LLMServiceObj serviceObj);
    Task SendInputAndGetResponse(LLMServiceObj serviceObj);
    Task RemoveProcess(string sessionId);
    Task StopRequest(string sessionId);

    string Type { get; }
    bool IsStateReady { get; }
    bool IsStateStarting { get; }
    bool IsStateFailed { get; }
    bool IsEnabled { get; }
    int LlmLoad { get; set; }
    event Action<int, string> LoadChanged;
    event Func<string, LLMServiceObj, Task> OnUserMessage;
    event Func<LLMServiceObj, Task> SendHistory;
    event Func<string, LLMServiceObj, Task> RemoveSavedSession;

}

public abstract class LLMRunnerFactoryBase : ILLMRunnerFactory
{
    private int _loadCount;

    public int LoadCount
    {
        get => _loadCount;
        set
        {
            _loadCount = value < 0 ? 0 : value;
        }
    }

    public abstract ILLMRunner CreateRunner(IServiceProvider serviceProvider, LLMServiceObj serviceObj, SemaphoreSlim? runnerSemaphore, List<ChatMessage> history, ICpuUsageMonitor cpuUsageMonitor);

}


public interface ILLMRunnerFactory
{
    int LoadCount { get; set; }
    ILLMRunner CreateRunner(IServiceProvider serviceProvider, LLMServiceObj serviceObj, SemaphoreSlim? runnerSemaphore, List<ChatMessage> history, ICpuUsageMonitor cpuUsageMonitor);

}


public class LLMProcessRunnerFactory : LLMRunnerFactoryBase
{

    public override ILLMRunner CreateRunner(IServiceProvider serviceProvider, LLMServiceObj serviceObj, SemaphoreSlim? runnerSemaphore, List<ChatMessage> history, ICpuUsageMonitor cpuUsageMonitor)
    {
        return new LLMProcessRunner(serviceProvider.GetRequiredService<ILogger<LLMProcessRunner>>(), serviceProvider.GetRequiredService<ILLMResponseProcessor>(), serviceProvider.GetRequiredService<SystemParams>(), serviceProvider.GetRequiredService<MLParams>(), serviceObj, runnerSemaphore, serviceProvider.GetRequiredService<IAudioGenerator>(), cpuUsageMonitor, serviceProvider.GetRequiredService<IQueryCoordinator>(), serviceProvider.GetRequiredService<ISystemPromptWriter>(), history);
    }
}

public class OpenAIRunnerFactory : LLMRunnerFactoryBase
{

    public override ILLMRunner CreateRunner(IServiceProvider serviceProvider, LLMServiceObj serviceObj, SemaphoreSlim? runnerSemaphore, List<ChatMessage> history, ICpuUsageMonitor cpuUsageMonitor)
    {
        return new OpenAIRunner(serviceProvider.GetRequiredService<ILogger<OpenAIRunner>>(), serviceProvider.GetRequiredService<ILLMResponseProcessor>(), serviceProvider.GetRequiredService<OpenAIService>(), serviceProvider.GetRequiredService<SystemParams>(), serviceProvider.GetRequiredService<MLParams>(), serviceObj, null, serviceProvider.GetRequiredService<IAudioGenerator>(), false, history, serviceProvider.GetRequiredService<IQueryCoordinator>(), serviceProvider.GetRequiredService<IToolsBuilderFactory>());
    }
}

public class HFRunnerFactory : LLMRunnerFactoryBase
{


    public override ILLMRunner CreateRunner(IServiceProvider serviceProvider, LLMServiceObj serviceObj, SemaphoreSlim? runnerSemaphore, List<ChatMessage> history, ICpuUsageMonitor cpuUsageMonitor)
    {
        return new OpenAIRunner(serviceProvider.GetRequiredService<ILogger<OpenAIRunner>>(), serviceProvider.GetRequiredService<ILLMResponseProcessor>(), serviceProvider.GetRequiredService<OpenAIService>(), serviceProvider.GetRequiredService<SystemParams>(), serviceProvider.GetRequiredService<MLParams>(), serviceObj, null, serviceProvider.GetRequiredService<IAudioGenerator>(), true, history, serviceProvider.GetRequiredService<IQueryCoordinator>(), serviceProvider.GetRequiredService<IToolsBuilderFactory>());
    }
}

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
        byokParams.LlmUseHF = true;
        byokParams.LlmProvider = "HuggingFace";
        byokParams.LlmHFUrl = provider.ChatCompletionsUrl;
        byokParams.LlmHFModelID = string.IsNullOrWhiteSpace(byok.Model) ? provider.DefaultModel : byok.Model;
        byokParams.LlmHFKey = apiKey;
        // OpenAI-compatible providers should use the standard chat/tool format.
        byokParams.LlmHFModelVersion = "gpt";
        byokParams.LlmHfProvider = "Unknown";
        byokParams.LlmHfSupportsFunctionCalling = byok.SupportsFunctionCalling;
        byokParams.LlmUseToolRoleForFunctionResponses = byok.UseToolRoleForFunctionResponses;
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
