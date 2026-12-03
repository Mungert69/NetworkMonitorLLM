using System;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using System.Threading;
using System.Diagnostics;
using System.Linq;
using System.Text.Json;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.Globalization;
using Betalgo.Ranul.OpenAI.ObjectModels.RequestModels;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using NetworkMonitor.Objects.ServiceMessage;
using NetworkMonitor.Objects;
using NetworkMonitor.Objects.Factory;
using NetworkMonitor.Utils.Helpers;
using NetworkMonitor.Coordinator;
using System.Security.Cryptography.X509Certificates;
namespace NetworkMonitor.LLM.Services;
// LLMProcessRunner.cs
public class LLMProcessRunner : ILLMRunner, ILocalLlmContextProvider
{
    //private ProcessWrapper _llamaProcess;
    private readonly ConcurrentDictionary<string, ProcessWrapper> _processes = new ConcurrentDictionary<string, ProcessWrapper>();
    private readonly ConcurrentDictionary<string, ITokenBroadcaster> _tokenBroadcasters = new ConcurrentDictionary<string, ITokenBroadcaster>();
    private readonly ConcurrentDictionary<string, List<LLMServiceObj>> _pendingResponses = new();
    private bool _sendOutput = false;
    private ILogger _logger;
    private ILLMResponseProcessor _responseProcessor;
    private MLParams _mlParams;
    private Timer _idleCheckTimer;
    private int _llmLoad;
    private SemaphoreSlim _processRunnerSemaphore;

    public string Type { get => "TestLLM"; }
    private bool _isStateReady = false;
    private bool _isStateStarting = false;
    private bool _isStateFailed = false;
    private bool _isEnabled = false;
    private string _serviceID;
    private LLMConfig _config;
    private LLMServiceObj _startServiceoObj;
    private readonly ISystemPromptWriter _systemPromptWriter;
    // Prompt generation updates shared cache settings; capture them before another session starts.
    private static readonly object PromptPreparationLock = new();
    private string? _sessionPromptName;
    private string? _sessionContextFileName;
    private readonly List<ChatMessage> _history;
    private readonly object _historyLock = new();
    private string _localLlmContext = string.Empty;
    private bool _restoreLocalLlmContext;

    public bool IsStateReady { get => _isStateReady; }
    public bool IsStateStarting { get => _isStateStarting; }
    public bool IsStateFailed { get => _isStateFailed; }
    public bool IsEnabled { get => _isEnabled; }
    public int LlmLoad { get => _llmLoad; set => _llmLoad = value; }
    public string LocalLlmContext => _localLlmContext;

    public event Action<int, string> LoadChanged;
#pragma warning disable CS0067
    public event Func<string, LLMServiceObj, Task> OnUserMessage;

    public event Func<LLMServiceObj, Task> SendHistory;
    public event Func<string, LLMServiceObj, Task> RemoveSavedSession;
#pragma warning restore CS0067 
    private ICpuUsageMonitor _cpuUsageMonitor;
    private readonly IQueryCoordinator _queryCoordinator;
    private readonly AudioStreamProvider _audioStreamProvider;
    private bool _createAudio = false;

    private ConcurrentDictionary<string, StringBuilder?> _assistantMessages = new ConcurrentDictionary<string, StringBuilder?>();
    private ConcurrentDictionary<string, StringBuilder?> _systemMessages = new ConcurrentDictionary<string, StringBuilder?>();

    internal void SetLocalLlmContext(string? localLlmContext)
    {
        _localLlmContext = localLlmContext ?? string.Empty;
        _restoreLocalLlmContext = !string.IsNullOrEmpty(_localLlmContext);
    }

    public LLMProcessRunner(ILogger<LLMProcessRunner> logger, ILLMResponseProcessor responseProcessor, SystemParams systemParams, MLParams mlParams, LLMServiceObj startServiceObj, SemaphoreSlim? processRunnerSemaphore, IAudioGenerator audioGenerator, ICpuUsageMonitor cpuUsageMonitor, IQueryCoordinator queryCoordinator, ISystemPromptWriter systemPromptWriter, List<ChatMessage> history)
    {
        _logger = logger;
        _responseProcessor = responseProcessor;
        _startServiceoObj = startServiceObj;
        _mlParams = mlParams;
        _serviceID = systemParams.ServiceID!;
        if (processRunnerSemaphore == null) throw new Exception(" Processor Runner Semaphore is null");
        _processRunnerSemaphore = processRunnerSemaphore;
        _cpuUsageMonitor = cpuUsageMonitor;
        _idleCheckTimer = new Timer(async _ => await CheckAndTerminateIdleProcesses(), null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1));
        _isEnabled = _mlParams.StartThisTestLLM;
        _queryCoordinator = queryCoordinator;
        _systemPromptWriter = systemPromptWriter;
        _history = history;
        _audioStreamProvider = new AudioStreamProvider(audioGenerator, _responseProcessor, _logger, Type,
            MonitorSessionRole.UsesHalVoice(MonitorSessionRole.Resolve(
                startServiceObj.ToolsDefinitionId ?? _serviceID, systemParams, mlParams,
                startServiceObj.LLMRunnerType, startServiceObj.SessionId)));
    }


    private async Task CheckAndTerminateIdleProcesses()
    {
        var idleDuration = TimeSpan.FromMinutes(_mlParams.LlmSessionIdleTimeout);
        var currentDateTime = DateTime.UtcNow;
        var sessionsToTerminate = _processes.Where(p => currentDateTime - p.Value.LastActivity > idleDuration).Select(p => p.Key).ToList();
        foreach (var sessionId in sessionsToTerminate)
        {
            await RemoveProcess(sessionId);
            await _responseProcessor.ProcessEnd(new LLMServiceObj() { SessionId = sessionId, LlmMessage = "Close: Session has timed out. Reload Assistant to start session again." });
            _logger.LogInformation($" LLM Service : terminated session {sessionId}");
        }
    }
    public void SetStartInfo(ProcessStartInfo startInfo, MLParams mlParams)
    {
        string promptPrefix = "";
        string promptMode = EnsureContextShiftFlag(mlParams.LlmPromptMode ?? string.Empty);
        string suffixCore = _config.AssistantHeader ?? string.Empty;
        string suffixWithEot = string.IsNullOrEmpty(_config.EOTToken)
            ? suffixCore
            : $"{_config.EOTToken}{suffixCore}";
        string promptSuffix = _config.AppendEotToSuffix
            ? $" --in-suffix \"{suffixWithEot}\" "
            : $" --in-suffix \"{suffixCore}\" ";
        int recommendedCpuCount = _cpuUsageMonitor.RecommendCpuCount(mlParams.LlmThreads, 80f);
        _logger.LogInformation($" CPU Usage using {recommendedCpuCount} from the configured {mlParams.LlmThreads} threads");
        if (_startServiceoObj.UserInfo.AccountType == null)
        {
            _startServiceoObj.UserInfo.AccountType = "Free";
            _logger.LogError($" Error : User {_startServiceoObj.UserInfo.UserID} account type is null setting to Free as default");
        }

        string permissionSuffix = "";

        var promptName = (_sessionPromptName ?? mlParams.LlmSystemPrompt) + permissionSuffix;
        string contextFileName;

        string[] splitFileName = (_sessionContextFileName ?? mlParams.LlmContextFileName).Split(new string[] { ".gguf" }, StringSplitOptions.None);

        if (splitFileName.Length > 1)
        {
            contextFileName = splitFileName[0] + permissionSuffix + ".gguf";
        }
        else
        {
            contextFileName = (_sessionContextFileName ?? mlParams.LlmContextFileName) + permissionSuffix;
        }
        string reversePrompt = $"-r \"{_config.EOTToken}\" ";
        if (!string.IsNullOrEmpty(_config.EOMToken)) reversePrompt += $"-r \"{_config.EOMToken}\" ";
        startInfo.FileName = $"{mlParams.LlmModelPath}llama.cpp/llama-completion";
        startInfo.Arguments = $" -c {mlParams.LlmCtxSize}  -m \"{mlParams.LlmModelPath + mlParams.LlmModelFileName}\" --prompt-cache \"{mlParams.LlmModelPath + contextFileName}\" --prompt-cache-ro -f \"{mlParams.LlmModelPath + promptName}\" {promptMode} {reversePrompt} {promptSuffix} --keep -1 --temp {mlParams.LlmTemperature?.ToString(CultureInfo.InvariantCulture) ?? "0.2"} -t {recommendedCpuCount} -tb {recommendedCpuCount} {promptPrefix}";
        _logger.LogInformation($"Running command : {startInfo.FileName}{startInfo.Arguments}");
        startInfo.UseShellExecute = false;
        startInfo.RedirectStandardInput = true;
        startInfo.RedirectStandardOutput = true;
        startInfo.CreateNoWindow = true;
    }

    private static string EnsureContextShiftFlag(string promptMode)
    {
        if (string.IsNullOrWhiteSpace(promptMode))
        {
            return "--context-shift";
        }

        if (promptMode.Contains("--context-shift", StringComparison.OrdinalIgnoreCase)
            || promptMode.Contains("--no-context-shift", StringComparison.OrdinalIgnoreCase))
        {
            return promptMode;
        }

        return $"{promptMode} --context-shift";
    }
    public async Task StartProcess(LLMServiceObj serviceObj)
    {
        if (!_cpuUsageMonitor.IsMemoryAvailable(6))
        {
            throw new Exception(" Test LLM is running low on memory resources. Please switch to TurboLLM");
        }
        _config = LLMConfigFactory.GetConfig(_mlParams.LlmVersion);
        lock (PromptPreparationLock)
        {
            _systemPromptWriter.EnsurePromptFile(serviceObj, _config);
            _sessionPromptName = MonitorSessionRole.PromptFileName(_mlParams.LlmSystemPrompt, serviceObj.SessionId);
            _sessionContextFileName = _mlParams.LlmContextFileName;
        }

        if (!_isEnabled || _isStateStarting) return;
        _isStateStarting = true;
        _isStateReady = false;
        _isStateFailed = false;
        if (_llmLoad > 0)
        {
            var chunkServiceObj = new LLMServiceObj(serviceObj)
            {
                LlmMessage = $"<load-count>{_llmLoad}</load-count>"
            };
            if (serviceObj.IsPrimaryLlm)
                await _responseProcessor.ProcessLLMOutput(chunkServiceObj);
        }

        LoadChanged?.Invoke(1, Type);
        await _processRunnerSemaphore.WaitAsync();
        try
        {
            _responseProcessor.IsManagedMultiFunc = false;
            if (_processes.ContainsKey(serviceObj.SessionId))
                throw new Exception("TestLLM Assistant already running");
            _logger.LogInformation($" LLM Service : Start Process for sessionsId {serviceObj.SessionId}");
            ProcessWrapper process;
            process = new ProcessWrapper();
            SetStartInfo(process.StartInfo, _mlParams);
            process.Start();
            await WaitForReadySignal(process);
            _processes[serviceObj.SessionId] = process;
        }
        catch
        {
            _isStateFailed = true;
            throw;
        }
        finally
        {
            _isStateStarting = false;
            _isStateReady = true;
            _processRunnerSemaphore.Release();
            LoadChanged?.Invoke(-1, Type); // Increment load for this type

        }



        var userInfo = serviceObj.IsUserLoggedIn
            ? new UserInfo { Email = serviceObj.UserInfo.Email }
            : new UserInfo();

        string functionResponse = string.Format(
            _config.FunctionResponseTemplate,
            "get_user_info",
            PrintPropertiesAsJson.PrintUserInfoPropertiesWithDate(
                userInfo,
                serviceObj.IsUserLoggedIn,
                serviceObj.GetClientStartTime().ToString("yyyy-MM-ddTHH:mm:ss"),
                false
            )
        );

        serviceObj.UserInput = functionResponse;
        // We have to set it as a not call as the function call is already in the history or context. so this is just user input as a function response 
        serviceObj.SetAsNotCall();
        _sendOutput = false;
        AddInitialAgentLocationMessage(serviceObj);
        if (!_mlParams.LlmNoInitMessage) await SendInputAndGetResponse(serviceObj);

        _logger.LogInformation($"LLM process started for session {serviceObj.SessionId}");
        _sendOutput = true;
        _isStateStarting = false;
        _isStateReady = true;
        _isStateFailed = false;
    }

    private void AddInitialAgentLocationMessage(LLMServiceObj serviceObj)
    {
        if (!serviceObj.IsPrimaryLlm) return;
        if (!string.IsNullOrWhiteSpace(serviceObj.ChatAgentLocation))
        {
            var message =
                $"The user is using an Agent with location {serviceObj.ChatAgentLocation.Trim()} " +
                "use this for the agent_location when calling experts unless the user specifies another agent location to use.";
            var key = $"agent_location_init_{serviceObj.SessionId}_{Guid.NewGuid():N}";
            _systemMessages.TryAdd(key, new StringBuilder(message));
            _logger.LogDebug(
                "Agent location init (LLMProcessRunner): {Location}",
                serviceObj.ChatAgentLocation.Trim());
        }

        if (!string.IsNullOrWhiteSpace(serviceObj.ChatDeviceContext))
        {
            var contextKey = $"agent_device_context_init_{serviceObj.SessionId}_{Guid.NewGuid():N}";
            _systemMessages.TryAdd(
                contextKey,
                new StringBuilder($"Device context for this session: {serviceObj.ChatDeviceContext.Trim()}"));
        }
    }

    public Task RemoveProcess(string sessionId)
    {
        _isStateReady = false;

        if (!_processes.TryGetValue(sessionId, out var process))
        {
            _isStateReady = true;
            throw new Exception("Process is not running for this session");
        }

        if (_tokenBroadcasters.TryRemove(sessionId, out var tokenBroadcaster))
        {
            try
            {
                // Call ReInit to gracefully cancel any ongoing operations
                tokenBroadcaster.ReInit(sessionId);
            }
            catch (Exception ex)
            {
                _logger.LogError($"Failed to reinitialize token broadcaster for sessionId {sessionId}: {ex.Message}");
            }
            finally
            {
                // Dispose of the token broadcaster if it implements IDisposable
                if (tokenBroadcaster is IDisposable disposableBroadcaster)
                {
                    disposableBroadcaster.Dispose();
                }

                // Nullify the reference to ensure cleanup
                tokenBroadcaster = null;
            }
        }


        _logger.LogInformation($"LLM Service: Attempting to remove process for sessionId {sessionId}");
        try
        {
            if (process != null && !process.HasExited)
            {
                // Send kill signal
                process.Kill();

                // Wait for process to exit
                if (!process.WaitForExit(5000)) // Wait 5 seconds
                {
                    _logger.LogWarning($"Process for sessionId {sessionId} did not exit after first Kill attempt. Retrying...");
                    process.Kill(); // Retry kill
                    if (!process.WaitForExit(3000)) // Wait additional 3 seconds
                    {
                        _logger.LogWarning($"Process did not exit gracefully for sessionId {sessionId}. Attempting forceful termination.");
                        ProcessKiller.ForceKillProcess(process);
                    }
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogError($"Error occurred while removing process for sessionId {sessionId}: {ex.Message}");
            _logger.LogError($"Error while shutting down process for sessionId {sessionId}: {ex.Message}");
            ProcessKiller.ForceKillProcess(process);
        }
        finally
        {
            try
            {
                if (process != null)
                {
                    process.Dispose();
                    process = null;

                }

            }
            catch { }
            finally
            {
                _processes.TryRemove(sessionId, out _);
            }

            _isStateFailed = true;
            _isStateReady = true;
        }

        _logger.LogInformation($"LLM process successfully removed for sessionId {sessionId}");
        return Task.CompletedTask;
    }


    public Task StopRequest(string sessionId)
    {
        _isStateReady = false;

        if (!_processes.TryGetValue(sessionId, out var process))
        {
            _isStateReady = true;
            throw new Exception("Process is not running for this session");
        }
        if (_tokenBroadcasters.TryGetValue(sessionId, out var tokenBroadcaster))
        {
            try
            {
                tokenBroadcaster.ReInit(sessionId);
                _logger.LogInformation($" Success : Stop tokenBroadCaster for sessionId {sessionId}");

            }
            catch (Exception ex)
            {
                _logger.LogError($" Error : failed to reinitialize token broadcaster for sessionId {sessionId}: {ex.Message}");
            }
        }
        else
        {
            _logger.LogWarning($" Warning : No tokenBroadCasters found for sessionId {sessionId}");

        }



        try
        {
            if (process != null && !process.HasExited)
            {
                ProcessSignalHelper.SendCtrlCSignal(process.UnderlyingProcess);
                _logger.LogInformation($" Success : sent Ctrl-C for sessionId {sessionId}");

            }
        }
        catch (Exception e)
        {
            _logger.LogError($" Error : Failed to send Ctrl+C to session {sessionId}. Error: {e.Message}");
        }

        _isStateReady = true;
        return Task.CompletedTask;

    }

    private async Task WaitForReadySignal(ProcessWrapper process)
    {
        bool isReady = false;
        string line;
        //await Task.Delay(10000);
        var cancellationTokenSource = new CancellationTokenSource();
        cancellationTokenSource.CancelAfter(TimeSpan.FromSeconds(_mlParams.LlmSystemPromptTimeout)); // Timeout after one minute
        while (!cancellationTokenSource.IsCancellationRequested)
        {
            line = await process.StandardOutput.ReadLineAsync();

            if (line != null && (line.Trim() == _config.EOTToken || line.Trim() == "<|LLM_STARTED|>"))
            {
                isReady = true;
                break;
            }
        }
        if (!isReady)
        {
            throw new Exception("TestLLM Assistant is currently handling a high volume of requests. Please try again later or consider switching to TurboLLM Assistant for a super fast uninterrupted service.");
        }
        _logger.LogInformation($" LLMService Process Started ");
    }
    private string EOTToken()
    {
        return _config.EOTToken ?? string.Empty;
    }

    private string FunctionResponseBuilder(LLMServiceObj pendingServiceObj)
    {
        // Replace line breaks with spaces
        string userInput = pendingServiceObj.UserInput.Replace("\r\n", " ").Replace("\n", " ");


        // Return the formatted response
        return string.Format(_config.FunctionResponseTemplate, pendingServiceObj.FunctionName, userInput);
    }

    private bool ShouldRecordHistory(LLMServiceObj serviceObj)
    {
        var shouldRecord = _sendOutput
            && serviceObj.IsPrimaryLlm;

        _logger.LogInformation($" [History] ShouldRecordHistory: shouldRecord={shouldRecord}, _sendOutput={_sendOutput}, IsPrimaryLlm={serviceObj.IsPrimaryLlm}, IsFunctionCall={serviceObj.IsFunctionCall}, IsFunctionCallResponse={serviceObj.IsFunctionCallResponse}, IsFunctionCallStatus={serviceObj.IsFunctionCallStatus}, IsFunctionStillRunning={serviceObj.IsFunctionStillRunning}, UserInputStarts=<|={serviceObj.UserInput.StartsWith("<|", StringComparison.Ordinal)}");

        return shouldRecord;
    }

    private void AddUserHistoryMessage(string userInput)
    {
        if (string.IsNullOrWhiteSpace(userInput))
        {
            _logger.LogInformation($" [History] AddUserHistoryMessage: SKIPPED - userInput is empty or whitespace");
            return;
        }

        lock (_historyLock)
        {
            _history.Add(ChatMessage.FromUser(userInput));
            _logger.LogInformation($" [History] AddUserHistoryMessage: ADDED user message, length={userInput.Length}, total history count={_history.Count}");
        }
    }

    private void AddAssistantHistoryMessage(string responseContent)
    {
        var assistantContent = CleanAssistantHistoryContent(responseContent);
        if (string.IsNullOrWhiteSpace(assistantContent))
        {
            _logger.LogInformation($" [History] AddAssistantHistoryMessage: SKIPPED - assistantContent is empty or whitespace after cleaning, original length={responseContent?.Length ?? 0}");
            return;
        }

        lock (_historyLock)
        {
            _history.Add(ChatMessage.FromAssistant(assistantContent));
            _logger.LogInformation($" [History] AddAssistantHistoryMessage: ADDED assistant message, cleaned length={assistantContent.Length}, original length={responseContent?.Length ?? 0}, total history count={_history.Count}");
        }
    }

    private string CleanAssistantHistoryContent(string responseContent)
    {
        var content = responseContent;
        if (string.IsNullOrWhiteSpace(content))
        {
            _logger.LogInformation($" [History] CleanAssistantHistoryContent: SKIPPED - content is empty or whitespace");
            return string.Empty;
        }

        _logger.LogInformation($" [History] CleanAssistantHistoryContent: STARTING - original length={content.Length}, AssistantHeader='{_config.AssistantHeader}', EOTToken='{_config.EOTToken}', EOMToken='{_config.EOMToken}'");

        foreach (var token in new[] { _config.AssistantHeader, _config.EOTToken, _config.EOMToken })
        {
            if (!string.IsNullOrEmpty(token))
            {
                var beforeLength = content.Length;
                content = content.Replace(token, string.Empty);
                var removedCount = beforeLength - content.Length;
                if (removedCount > 0)
                {
                    _logger.LogInformation($" [History] CleanAssistantHistoryContent: REMOVED token '{token}', removed {removedCount} characters");
                }
            }
        }

        var trimmedContent = content.Trim();
        _logger.LogInformation($" [History] CleanAssistantHistoryContent: FINISHED - final length={trimmedContent.Length}, trimmed={(content.Length - trimmedContent.Length)} characters");

        return trimmedContent;
    }

    private async Task ReplayHistory(string sessionId)
    {
        List<ChatMessage> historySnapshot;
        lock (_historyLock)
        {
            historySnapshot = _history
                .Where(message => message.Role == "user" || message.Role == "assistant")
                .ToList();
        }

        _logger.LogInformation($" [History] ReplayHistory: STARTING - sessionId={sessionId}, total history count={_history.Count}, filtered count for replay={historySnapshot.Count}");

        int userCount = 0;
        int assistantCount = 0;

        foreach (var message in historySnapshot)
        {
            if (message.Role == "user") userCount++;
            else if (message.Role == "assistant") assistantCount++;

            _logger.LogInformation($" [History] ReplayHistory: REPLAYING message - Role={message.Role}, ContentLength={message.Content?.Length ?? 0}, ContentPreview={(message.Content?.Length > 50 ? message.Content.Substring(0, 50) + "..." : message.Content)}");

            var responseServiceObj = new LLMServiceObj
            {
                SessionId = sessionId,
                LlmMessage = message.Role == "user"
                    ? $"<User:> {message.Content}\n\n"
                    : $"<Assistant:> {message.Content}\n"
            };

            await _responseProcessor.ProcessLLMOutput(responseServiceObj);
        }

        _logger.LogInformation($" [History] ReplayHistory: COMPLETED - replayed {historySnapshot.Count} messages (user={userCount}, assistant={assistantCount})");
    }


    public async Task SendInputAndGetResponse(LLMServiceObj serviceObj)
    {
        if (serviceObj.UserInput.StartsWith("<|REMOVE_SAVED_SESSION|>"))
        {
            string fullSessionId = serviceObj.UserInput.Replace("<|REMOVE_SAVED_SESSION|>", string.Empty).Trim();
            if (!string.IsNullOrEmpty(fullSessionId) && RemoveSavedSession != null)
            {

                await RemoveSavedSession.Invoke(fullSessionId, serviceObj);

                _logger.LogInformation($"Success: Removed saved sessionId {fullSessionId}");
            }
            else
            {
                _logger.LogWarning("Warning: Empty or invalid session ID after removing prefix.");
            }
            return;
        }
        if (serviceObj.UserInput == "<|REPLAY_HISTORY|>")
        {
            _logger.LogInformation($" [History] REPLAY_HISTORY command received for sessionId={serviceObj.SessionId}, current history count before replay={_history.Count}");
            await ReplayHistory(serviceObj.SessionId);
            if (SendHistory != null) await SendHistory.Invoke(serviceObj);
            _logger.LogInformation($" [History] Replayed TestLLM history for sessionId {serviceObj.SessionId}");
            return;
        }
        if (serviceObj.UserInput.StartsWith("<|GET_HISTORY_DISPLAY|>", StringComparison.Ordinal))
        {
            var requestedServiceId = serviceObj.UserInput
                .Substring("<|GET_HISTORY_DISPLAY|>".Length)
                .Trim();
            if (!string.IsNullOrWhiteSpace(requestedServiceId))
            {
                serviceObj.HistoryServiceId = requestedServiceId;
            }
            if (SendHistory != null) await SendHistory.Invoke(serviceObj);
            _logger.LogInformation($" Sent history display names for serviceId {serviceObj.HistoryServiceId ?? "default"}");
            return;
        }
        if (serviceObj.UserInput == "<|STOP_AUDIO|>")
        {
            _createAudio = false;
            _logger.LogInformation("Stopping Create Audio for TestLLM");
            return;
        }
        if (serviceObj.UserInput == "<|START_AUDIO|>")
        {
            _createAudio = true;
            _logger.LogInformation("Starting Create Audio for TestLLM");
            return;
        }
        _isStateReady = false;
        int sendLlmLoad = 0;
        if (_llmLoad > 0)
        {
            sendLlmLoad = _llmLoad;
        }
        LoadChanged?.Invoke(1, Type);
        CancellationTokenSource cts = new CancellationTokenSource(TimeSpan.FromSeconds(_mlParams.LlmUserPromptTimeout)); // Default timeout is 30 seconds, can be adjusted
        await _processRunnerSemaphore.WaitAsync();
        try
        {
            _logger.LogInformation($"  LLMService : SendInputAndGetResponse() :");
            if (!_processes.TryGetValue(serviceObj.SessionId, out var process))
            {
                _isStateFailed = true;
                throw new Exception($"No Assistant found for sessionId= {serviceObj.SessionId}. Try reloading the Assistant or refreshing the page. If the problems persists contact support@freenetworkmontior.click");
            }
            if (process == null || process.HasExited)
            {
                _isStateFailed = true;
                throw new InvalidOperationException("TestLLM Assistant is not running.  Try reloading the Assistant or refreshing the page. If the problems persists contact support@freenetworkmontior.click");
            }
            if (_isStateFailed)
            {
                throw new InvalidOperationException("TestLLM Assistant is in a failed state.  Try reloading the Assistant or refreshing the page. If the problems persists contact support@freenetworkmontior.click");
            }
            process.LastActivity = DateTime.UtcNow;
            ITokenBroadcaster? tokenBroadcaster;
            // Check if all function calls for this MessageID have been processed
            if (serviceObj.IsFunctionCallResponse && !serviceObj.IsFunctionCallStatus)
            {
                if (!serviceObj.IsFunctionStillRunning)
                {
                    _responseProcessor.MarkFunctionAsProcessed(serviceObj);
                    bool allResponsesReady = _responseProcessor.AreAllFunctionsProcessed(serviceObj.MessageID);
                    if (!allResponsesReady)
                    {
                        _logger.LogInformation("Waiting for additional function calls to complete.");
                        return;
                    }
                    else
                    {
                        _assistantMessages.TryRemove(serviceObj.MessageID, out _);
                    }

                }
                else
                {
                    //TODO work out how to use function still running messages
                    _logger.LogInformation("Ignoring FunctionStillRunning message.");
                    return;
                }


            }

            if (_tokenBroadcasters.TryGetValue(serviceObj.SessionId, out tokenBroadcaster))
            {
                tokenBroadcaster.ReInit(serviceObj.SessionId);
            }
            else
            {
                tokenBroadcaster = _config.CreateBroadcaster(_responseProcessor, _logger, _mlParams.XmlFunctionParsing);

                if (!_tokenBroadcasters.TryAdd(serviceObj.SessionId, tokenBroadcaster))
                {
                    _logger.LogError($"Failed to add TokenBroadcaster for sessionId {serviceObj.SessionId}");
                    throw new InvalidOperationException($"Failed to add TokenBroadcaster for sessionId {serviceObj.SessionId}");
                }
                tokenBroadcaster.Init(_config);

            }
            bool shouldRecordHistory = ShouldRecordHistory(serviceObj);
            if (shouldRecordHistory)
            {
                AddUserHistoryMessage(serviceObj.UserInput);
            }
            int responseContentStartLength = tokenBroadcaster.ResponseContent.Length;

            string userInput = serviceObj.UserInput;
            var preAssistantMessage = "";
            var preSystemMessage = "";
            var functionStatusMessage = "";
            if (_sendOutput)
            {
                userInput = userInput.Replace("\r\n", " ").Replace("\n", " ");

                //userInput = userInput.Replace("\r\n", "\\\n").Replace("\n", "\\\n");
                if (serviceObj.IsFunctionCallStatus)
                {
                    functionStatusMessage = FunctionResponseBuilder(serviceObj) + EOTToken();
                }
                else if (serviceObj.IsFunctionCallResponse)
                {
                    var processedFunctionCalls = _responseProcessor.GetProcessedFunctionCalls(serviceObj.MessageID);
                    var constructedInputs = processedFunctionCalls.Select((pendingServiceObj, index) =>
                        {
                            userInput = FunctionResponseBuilder(pendingServiceObj);
                            // Add "<|eot_id|>" etc. if it's not the last item
                            if (index < processedFunctionCalls.Count - 1)
                            {
                                userInput = userInput + EOTToken();
                            }

                            return userInput;
                        });

                    // Combine the constructed inputs for all responses
                    userInput = string.Join("", constructedInputs);
                    _responseProcessor.ClearFunctionCallTracker(serviceObj.MessageID);
                }
                else
                {
                    preSystemMessage = string.Join("", _systemMessages.Select(entry =>
             {
                 var systemMessage = entry.Value?.ToString() ?? string.Empty;
                 return string.Format(_config.SystemMessageTemplate, systemMessage);
             }));


                    _systemMessages.Clear();
                    preAssistantMessage = string.Join("", _assistantMessages.Select(entry =>
                  {
                      var assistantMessage = entry.Value?.ToString() ?? string.Empty;
                      return string.Format(_config.AssistantMessageTemplate, assistantMessage);
                  }));
                    _assistantMessages.Clear();


                    userInput = string.Format(_config.UserInputTemplate, userInput);
                }


            }


            string llmInput = preSystemMessage + preAssistantMessage + functionStatusMessage + userInput;
            if (string.IsNullOrEmpty(llmInput))
            {
                _logger.LogWarning(" Warning : LLM Input is empty");
                return;
            }
            string inputToWrite = llmInput;
            if (_sendOutput && _restoreLocalLlmContext)
            {
                inputToWrite = _localLlmContext + llmInput;
                _restoreLocalLlmContext = false;
                _logger.LogInformation(
                    "Restoring local llama context. SessionId={SessionId} ContextCharacters={ContextCharacters}",
                    serviceObj.SessionId,
                    _localLlmContext.Length);
            }

            await tokenBroadcaster.SetUp(serviceObj, _sendOutput, sendLlmLoad);
            await process.StandardInput.WriteLineAsync(inputToWrite);
            await process.StandardInput.FlushAsync();
            _logger.LogDebug($" LLM INPUT -> {inputToWrite}");
            // Wait for a response or a timeout
            Task broadcastTask = tokenBroadcaster.BroadcastAsync(process, serviceObj, userInput);
            if (await Task.WhenAny(broadcastTask, Task.Delay(Timeout.Infinite, cts.Token)) == broadcastTask)
            {
                // Task completed within timeout
                await broadcastTask;
                if (tokenBroadcaster != null && tokenBroadcaster.AssistantMessage != null)
                {
                    if (tokenBroadcaster.AssistantMessage != null) _assistantMessages.TryAdd(serviceObj.MessageID, tokenBroadcaster.AssistantMessage);
                    tokenBroadcaster.AssistantMessage = null;
                }
                if (tokenBroadcaster != null && tokenBroadcaster.SystemMessage != null)
                {
                    if (tokenBroadcaster.SystemMessage != null) _systemMessages.TryAdd(serviceObj.MessageID, tokenBroadcaster.SystemMessage);
                    tokenBroadcaster.SystemMessage = null;
                }

                if (shouldRecordHistory && tokenBroadcaster != null)
                {
                    var responseContent = tokenBroadcaster.ResponseContent.Length > responseContentStartLength
                        ? tokenBroadcaster.ResponseContent.Substring(responseContentStartLength)
                        : tokenBroadcaster.ResponseContent;

                    _localLlmContext += llmInput + responseContent;

                    _logger.LogInformation($" [History] About to add assistant message to history - shouldRecordHistory={shouldRecordHistory}, responseContent length={responseContent.Length}, tokenBroadcaster.ResponseContent total length={tokenBroadcaster.ResponseContent.Length}, responseContentStartLength={responseContentStartLength}");
                    AddAssistantHistoryMessage(responseContent);
                    _logger.LogInformation($" [History] After adding assistant message - current history count={_history.Count}");

                    // Persist the completed turn after both sides have been added to the
                    // transcript. This mirrors the remote-runner history lifecycle and
                    // ensures a timeout or restart does not discard the final response.
                    if (OnUserMessage != null)
                    {
                        int wordLimit = 5;
                        string historyTitle = string.Join(" ", serviceObj.UserInput.Split(' ').Take(wordLimit));
                        await OnUserMessage.Invoke(historyTitle, serviceObj);
                    }
                }
                else
                {
                    _logger.LogInformation($" [History] NOT adding assistant message to history - shouldRecordHistory={shouldRecordHistory}, tokenBroadcaster is null={tokenBroadcaster == null}");
                }

                if (_createAudio && serviceObj.IsPrimaryLlm && tokenBroadcaster != null)
                {
                    string responseTextForAudio = ExtractAudioNarration(tokenBroadcaster.ResponseContent, userInput);
                    _audioStreamProvider.QueueAudioStreamBestEffort(responseTextForAudio, serviceObj);
                }
            }
            else
            {

                _logger.LogWarning($"Session  {serviceObj.SessionId} timed out. Terminating process.");
                await RemoveProcess(serviceObj.SessionId);
                _isStateFailed = true;
                _isStateReady = true;
                throw new Exception("TestLLM Assistant is currently handling a high volume of requests. Please try again later or consider switching to TurboLLM Assistant for a super fast uninterrupted service.");

            }
        }
        catch (Exception ex)
        {
            _isStateFailed = true;
            await NotifyErrorToUser(serviceObj, ex);
            _logger.LogError(ex, "TestLLM runner failed while processing input for sessionId {SessionId}", serviceObj.SessionId);
            return;
        }
        finally
        {

            _processRunnerSemaphore.Release();
            _isStateReady = true;
            LoadChanged?.Invoke(-1, Type);

        }
    }

    private string ExtractAudioNarration(string rawResponse, string userInput)
    {
        if (string.IsNullOrWhiteSpace(rawResponse))
        {
            return string.Empty;
        }

        string text = rawResponse;
        if (!string.IsNullOrEmpty(_config.AssistantHeader))
        {
            text = text.Replace(_config.AssistantHeader, string.Empty, StringComparison.Ordinal);
        }
        if (!string.IsNullOrEmpty(_config.UserReplace))
        {
            text = text.Replace(_config.UserReplace, string.Empty, StringComparison.Ordinal);
        }
        if (!string.IsNullOrEmpty(_config.FunctionReplace))
        {
            text = text.Replace(_config.FunctionReplace, string.Empty, StringComparison.Ordinal);
        }
        if (!string.IsNullOrEmpty(_config.EOTToken))
        {
            text = text.Replace(_config.EOTToken, string.Empty, StringComparison.Ordinal);
        }
        if (!string.IsNullOrEmpty(_config.EOMToken))
        {
            text = text.Replace(_config.EOMToken, string.Empty, StringComparison.Ordinal);
        }
        if (!string.IsNullOrEmpty(_config.ThinkBeginToken) && !string.IsNullOrEmpty(_config.ThinkEndToken))
        {
            string beginToken = Regex.Escape(_config.ThinkBeginToken);
            string endToken = Regex.Escape(_config.ThinkEndToken);
            text = Regex.Replace(text, $@"{beginToken}.*?{endToken}", string.Empty, RegexOptions.Singleline);
        }
        else
        {
            text = text.Replace("<think>", string.Empty, StringComparison.OrdinalIgnoreCase);
            text = text.Replace("</think>", string.Empty, StringComparison.OrdinalIgnoreCase);
        }

        text = Regex.Replace(text, @"<\|[^>]+\|>", string.Empty);
        text = text.Trim();

        if (!string.IsNullOrWhiteSpace(userInput) &&
            text.StartsWith(userInput, StringComparison.Ordinal))
        {
            text = text.Substring(userInput.Length).TrimStart();
        }

        if (LooksLikeFunctionCallPayload(text))
        {
            return string.Empty;
        }

        return text;
    }

    private static bool LooksLikeFunctionCallPayload(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return true;
        }

        string trimmed = text.Trim();
        if (Regex.IsMatch(trimmed, @"<\s*tool_call\b|<\s*function_call\b|<\s*function=", RegexOptions.IgnoreCase))
        {
            return true;
        }
        if (trimmed.Contains("FUNCTION CALL:", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
        if (trimmed.StartsWith("{", StringComparison.Ordinal) &&
            (trimmed.Contains("\"parameters\"", StringComparison.OrdinalIgnoreCase) ||
             trimmed.Contains("\"arguments\"", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return false;
    }

    private async Task NotifyErrorToUser(LLMServiceObj serviceObj, Exception ex)
    {
        try
        {
            string detail = ex.Message ?? "Unknown error";
            string message = $"I encountered an error in {Type}. Error detail: {detail}";

            if (serviceObj.IsPrimaryLlm || serviceObj.IsSystemLlm)
            {
                var responseObj = new LLMServiceObj(serviceObj, fs => fs.SetAsResponseErrorComplete())
                {
                    LlmMessage = message
                };
                await _responseProcessor.ProcessLLMOutputError(responseObj);
            }
            else
            {
                var responseObj = new LLMServiceObj(serviceObj, fs => fs.SetAsResponseComplete())
                {
                    LlmMessage = message
                };
                await _responseProcessor.ProcessLLMOutput(responseObj);
            }
        }
        catch (Exception notifyEx)
        {
            _logger.LogError(notifyEx, "Failed to send user-facing TestLLM error message.");
        }
    }

}
