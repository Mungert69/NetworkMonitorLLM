using System;
using System.IO;
using System.Text;
using System.Linq;
using System.Threading.Tasks;
using System.Threading;
using System.Diagnostics;
using System.Collections.Generic;
using Microsoft.Extensions.Logging;
using NetworkMonitor.Objects.ServiceMessage;
using NetworkMonitor.Objects;
using System.Xml;
using Newtonsoft.Json;
using System.Text.RegularExpressions;


namespace NetworkMonitor.LLM.Services
{
    public interface ITokenBroadcaster
    {
        void Init(LLMConfig config);
        void ReInit(string sessionId);
        Task SetUp(LLMServiceObj serviceObj, bool sendOutput, int llmLoad);
        StringBuilder? AssistantMessage { get; set; }
        StringBuilder? SystemMessage { get; set; }
        Task BroadcastAsync(ProcessWrapper process, LLMServiceObj serviceObj, string userInput);
        List<(string json, string functionName)> ParseInputForJson(string input);
        List<(string json, string functionName)> ParseInputForXml(string input);
        string ResponseContent { get; }
        string FinishReason { get; }
        bool IsAddAssistant { get; set; }
        bool UseHttpProcess { get; set; }



    }

    public abstract class TokenBroadcasterBase : ITokenBroadcaster, IDisposable
    {
        protected readonly ILLMResponseProcessor _responseProcessor;
        protected readonly ILogger _logger;
        protected CancellationTokenSource _cancellationTokenSource;
        protected bool _isPrimaryLlm;
        protected bool _isSystemLlm;
        protected bool _isFuncCalled;
        StringBuilder? _assistantMessage = null;
        StringBuilder? _systemMessage = null;
        protected bool _xmlFunctionParsing = false;
        private bool _disposed = false; // To detect redundant calls to Dispose
        protected string _userReplace = "";
        protected string _functionReplace = "";
        protected string _assistantHeader = "";
        protected int _stopAfter = 2;
        protected List<string> _endTokens = new List<string>();

        protected string _thinkBeginToken = "";
        protected string _thinkEndToken = "";
        //protected LLMConfig _config;
        protected HashSet<string> _ignoreParameters;
        private bool _isAddAssistant = false;
        private bool _useHttpProcess = false;
        private StringBuilder _responseContentBuilder = new StringBuilder();
        public string ResponseContent => _responseContentBuilder.ToString();
        public string FinishReason { get; private set; } = string.Empty;
        private readonly Queue<(string? FunctionName, string? ArgumentsJson)> _recentFunctionCalls = new Queue<(string?, string?)>();
        private const int MaxRecentFunctionCalls = 5; // Adjust as needed
        public StringBuilder? SystemMessage { get => _systemMessage; set => _systemMessage = value; }
        public StringBuilder? AssistantMessage { get => _assistantMessage; set => _assistantMessage = value; }
        public bool IsAddAssistant { get => _isAddAssistant; set => _isAddAssistant = value; }
        public bool UseHttpProcess { get => _useHttpProcess; set => _useHttpProcess = value; }


        protected TokenBroadcasterBase(ILLMResponseProcessor responseProcessor, ILogger logger, bool xmlFunctionParsing, HashSet<string> ignoreParameters)
        {
            _responseProcessor = responseProcessor;
            _xmlFunctionParsing = xmlFunctionParsing;
            _ignoreParameters = ignoreParameters;
            _logger = logger;
            _cancellationTokenSource = new CancellationTokenSource();
        }

        public void ReInit(string sessionId)
        {
            _logger.LogInformation("Cancel due to ReInit called");
            try
            {
                _cancellationTokenSource.Cancel();
            }
            catch (ObjectDisposedException ex)
            {
                _logger.LogWarning($"CancellationTokenSource was already disposed: {ex.Message}");
            }

            _cancellationTokenSource.Dispose();
            _cancellationTokenSource = new CancellationTokenSource();
        }


        protected virtual string RemoveThinking(string input, string thinkTag = "think")
        {
            string pattern = "";
            if (!string.IsNullOrEmpty(_thinkBeginToken) && !string.IsNullOrEmpty(_thinkEndToken))
            {
                string beginToken = Regex.Escape(_thinkBeginToken);
                string endToken = Regex.Escape(_thinkEndToken);
                pattern = $@"{beginToken}.*?{endToken}";
            }
            else
            {
                string escapedTag = Regex.Escape(thinkTag);
                pattern = $@"<{escapedTag}>.*?</{escapedTag}>";
            }



            // Perform the replacement
            string result = Regex.Replace(input, pattern, "", RegexOptions.Singleline);

            return result;
        }


        public async Task SendLLMPrimaryChunk(LLMServiceObj serviceObj, string chunk)
        {
            var chunkServiceObj = new LLMServiceObj(serviceObj)
            {
                LlmMessage = chunk
            };
            if (_isPrimaryLlm)
                await _responseProcessor.ProcessLLMOutput(chunkServiceObj);
        }

        public async Task SendLLMPrimary(LLMServiceObj serviceObj)
        {

            if (_isPrimaryLlm)
                await _responseProcessor.ProcessLLMOutput(serviceObj);
        }
        public async Task SendLLM(LLMServiceObj serviceObj)
        {
            await _responseProcessor.ProcessLLMOutput(serviceObj);
        }
        public async Task SendFunctionCall(LLMServiceObj serviceObj)
        {
            await _responseProcessor.ProcessFunctionCall(serviceObj);
        }

        public void Init(LLMConfig config)
        {
            _userReplace = config.UserReplace;
            _functionReplace = config.FunctionReplace;
            _assistantHeader = config.AssistantHeader;
            _thinkBeginToken = config.ThinkBeginToken;
            _thinkEndToken = config.ThinkEndToken;
            _endTokens = new List<string>();
            _endTokens.Add(config.EOTToken);
            if (!string.IsNullOrEmpty(config.EOMToken)) _endTokens.Add(config.EOMToken);



        }


        public async Task SetUp(LLMServiceObj serviceObj, bool sendOutput, int llmLoad)
        {
            _isPrimaryLlm = serviceObj.IsPrimaryLlm;
            _isSystemLlm = serviceObj.IsSystemLlm;
            _logger.LogInformation($"IsSystemLlm {_isSystemLlm} IsPrimaryLlm {_isPrimaryLlm}");
            _responseProcessor.SendOutput = sendOutput;
            _isFuncCalled = false;

            await SendLLMPrimaryChunk(serviceObj, "</llm-busy>");
            if (llmLoad > 0)
            {
                await SendLLMPrimaryChunk(serviceObj, $"<load-count>{llmLoad}</load-count>");
                _logger.LogInformation($"<load-count>{llmLoad}</load-count>");
            }

        }

        public async Task SendHeader(LLMServiceObj serviceObj, string userInput)
        {
            var chunkServiceObj = new LLMServiceObj(serviceObj);
            if (_isAddAssistant)
            {
                chunkServiceObj.LlmMessage = "<Assistant:>";
                await SendLLMPrimary(chunkServiceObj);
                return;
            }
            if (serviceObj.IsFunctionCallResponse)
            {
                userInput = userInput.Replace(_functionReplace, "<Function Response:> ");
                userInput = StripExtraFuncHeader(userInput);
                userInput = userInput.Replace("\n", "");
                chunkServiceObj.LlmMessage = userInput;
            }
            else chunkServiceObj.LlmMessage = userInput.Replace(_userReplace, "<User:> ") + "\n";
            await SendLLMPrimary(chunkServiceObj);


        }
        protected virtual string StripExtraFuncHeader(string input)
        {
            return input;
        }

        protected string ConvertToContent(string line)
        {
            var jsonContent = line["data:".Length..].Trim();
            if (jsonContent.Contains("data: [DONE]")) return "<|DONE|>";

            try
            {
                var partialResponse = JsonConvert.DeserializeObject<StreamingChatCompletionChunk>(jsonContent);
                var choice = partialResponse?.Choices?.FirstOrDefault();
                if (!string.IsNullOrWhiteSpace(choice?.FinishReason))
                {
                    FinishReason = choice.FinishReason;
                }
                var contentChunk = choice?.Delta?.Content ?? "";
                return contentChunk;
            }
            catch
            {
                return "<|Error|>";
            }
        }

        public virtual async Task BroadcastAsync(ProcessWrapper process, LLMServiceObj serviceObj, string userInput)
        {
            _logger.LogWarning(" Start BroadcastAsyc() ");
            await SendHeader(serviceObj, userInput);


            var lineBuilder = new StringBuilder();
            var llmOutFull = new StringBuilder();
            _responseContentBuilder = new StringBuilder();
            FinishReason = string.Empty;
            int stopCount = 0;

            try
            {
                while (!_cancellationTokenSource.Token.IsCancellationRequested)
                {
                    byte[] buffer = new byte[1024];
                    int charRead;
                    if (_useHttpProcess) charRead = await process.ReadAsync(buffer, 0, buffer.Length, _cancellationTokenSource.Token);
                    else charRead = await process.StandardOutput.ReadAsync(buffer, 0, buffer.Length, _cancellationTokenSource.Token);

                    if (charRead == 0)
                    {
                        if (_useHttpProcess)
                        {
                            // HTTP/SSE mode should end with [DONE]. A closed stream before that is an error.
                            throw new InvalidOperationException("HTTP stream closed before [DONE] marker was received.");
                        }

                        // Local llama-completion mode: 0 bytes is EOF only when process/stream has ended.
                        if (process.HasExited || process.StandardOutputEndOfStream)
                        {
                            throw new InvalidOperationException("LLM process stream ended before completion.");
                        }

                        await Task.Delay(200, _cancellationTokenSource.Token);
                        continue;
                    }

                    string textChunk = Encoding.UTF8.GetString(buffer, 0, charRead);
                    if (_useHttpProcess)
                    {
                        textChunk = ConvertToContent(textChunk);
                        if (textChunk == "<|DONE|>")
                        {
                            _cancellationTokenSource.Cancel();
                            break;
                        }

                    }
                    llmOutFull.Append(textChunk);
                    _responseContentBuilder.Append(textChunk);
                    await SendLLMPrimaryChunk(serviceObj, textChunk);
                    string llmOutStr = llmOutFull.ToString();
                    int eotIdCount = CountOccurrences(llmOutStr, _endTokens);

                    if (eotIdCount > stopCount)
                    {
                        stopCount++;
                        _logger.LogInformation($" Stop count {stopCount} output is {llmOutStr} ");

                    }
                    if (stopCount == _stopAfter)
                    {
                        await ProcessLine(llmOutStr, serviceObj);
                        _logger.LogInformation($" Cancel due to {stopCount} end tokens detected ");
                        _cancellationTokenSource.Cancel(); // Cancel after second <|eot_id|>}

                    }
                }

                if (!_isPrimaryLlm && !_isFuncCalled)
                {
                    string llmOutput = llmOutFull.ToString();
                    foreach (var token in _endTokens)
                    {
                        llmOutput = llmOutput.Replace(token, "");
                    }
                    llmOutput = llmOutput.Replace(_assistantHeader, "");

                    string extraMessage = "";
                    if (_isSystemLlm)
                    {
                        extraMessage += " From System LLM ";
                    }
                    else llmOutput = llmOutput.Replace("\n", " ");
                    var finalServiceObj = new LLMServiceObj(serviceObj, fs => fs.SetAsResponseComplete());
                    llmOutput = RemoveThinking(llmOutput);
                    finalServiceObj.LlmMessage = llmOutput;
                    await _responseProcessor.ProcessLLMOutput(finalServiceObj);
                    _logger.LogInformation($" --> Sent redirected LLM Output {extraMessage}{finalServiceObj.LlmMessage}");
                }
            }
            catch (OperationCanceledException)
            {
                _logger.LogInformation("Read operation canceled due to CancellationToken.");
                await SendLLMPrimaryChunk(serviceObj, "\n");

            }
            finally
            {
                await SendLLMPrimaryChunk(serviceObj, "</llm-listening>");
            }
            _logger.LogInformation(" --> Finished LLM Interaction ");
        }

        protected int CountOccurrences(string source, List<string> substrings)
        {
            int count = 0;
            foreach (var substring in substrings)
            {
                int index = 0;
                while ((index = source.IndexOf(substring, index)) != -1)
                {
                    count++;
                    index += substring.Length;
                }
            }
            return count;
        }


        protected bool IsTokenComplete(StringBuilder tokenBuilder)
        {
            return tokenBuilder.Length > 0 && char.IsWhiteSpace(tokenBuilder[^1]);
        }

        protected async Task ProcessLine(string line, LLMServiceObj serviceObj)
        {
            var responseServiceObj = new LLMServiceObj(serviceObj);
            if (serviceObj.IsFunctionCallResponse) await SendLLMPrimaryChunk(responseServiceObj, "</functioncall-complete>");

            List<(string json, string functionName)> functionCalls = new();
            if (_xmlFunctionParsing) functionCalls = ParseInputForXml(line);
            else functionCalls = ParseInputForJson(line);

            bool makeAssistantMessage = false;

            if (makeAssistantMessage) _assistantMessage = new StringBuilder($"I have called the following functions ");
            bool isDuplicateSet = false;
            bool isDuplicate = false;
            int duplicateCount = 0;
            foreach (var (jsonArguments, functionName) in functionCalls)
            {
                if (!string.IsNullOrWhiteSpace(jsonArguments))
                {

                    if (!isDuplicateSet) isDuplicate = _recentFunctionCalls.Any(f =>
                   f.FunctionName == functionName &&
                   f.ArgumentsJson == jsonArguments);

                    if (!isDuplicateSet && isDuplicate)
                    {
                        isDuplicateSet = true;
                        duplicateCount = _recentFunctionCalls.Count(f =>
                    f.FunctionName == functionName &&
                    f.ArgumentsJson == jsonArguments);
                    }
                    _recentFunctionCalls.Enqueue((functionName, jsonArguments));

                    if (makeAssistantMessage && _assistantMessage != null) _assistantMessage.Append($" {functionName} ");

                    _logger.LogInformation($"ProcessLLMOutput(call_func) -> {jsonArguments}");
                    responseServiceObj.LlmMessage = "</functioncall>";
                    await SendLLMPrimary(responseServiceObj);
                    responseServiceObj.LlmMessage = "";
                    responseServiceObj.SetAsCall();
                    responseServiceObj.JsonFunction = jsonArguments;
                    responseServiceObj.FunctionName = functionName;
                    responseServiceObj.IsProcessed = false;
                    await SendFunctionCall(responseServiceObj);
                    _isFuncCalled = true;

                }
            }
            if (makeAssistantMessage && _assistantMessage != null) _assistantMessage.Append($" using message_id {serviceObj.MessageID}");
            int numDequeue = MaxRecentFunctionCalls;
            if (isDuplicate && duplicateCount > 1)
            {
                _logger.LogWarning($"Possible loop detected when calling functions");
                if (SystemMessage == null) SystemMessage = new StringBuilder();
                SystemMessage.AppendLine("You are possibly stuck in a loop. You need to stop calling functions and check what the user wants to do.");
                numDequeue = 0;
            }
            while (_recentFunctionCalls.Count > numDequeue)
            {
                _recentFunctionCalls.Dequeue(); // Maintain queue size
            }
            responseServiceObj.LlmMessage = "<end-of-line>";
            await SendLLMPrimary(responseServiceObj);
        }




        public virtual List<(string json, string functionName)> ParseInputForXml(string input)
        {
            var functionCalls = new List<(string json, string functionName)>();
            if (string.IsNullOrWhiteSpace(input))
            {
                return functionCalls;
            }

            // Match complete function call blocks with either quote style. Parameter extraction is
            // deliberately separate so slightly malformed XML (for example a closing </parameter>
            // instead of </parameters>) can still be repaired.
            var pattern = @"<function_call\s+name\s*=\s*(?:""(?<dq>[^""]*)""|'(?<sq>[^']*)')\s*>(?<body>.*?)</function_call\s*>";
            var matches = Regex.Matches(input, pattern, RegexOptions.Singleline | RegexOptions.IgnoreCase);

            foreach (Match match in matches)
            {
                var functionName = match.Groups["dq"].Success
                    ? match.Groups["dq"].Value
                    : match.Groups["sq"].Value;
                if (string.IsNullOrWhiteSpace(functionName))
                {
                    continue;
                }

                var parameters = ExtractXmlParameters(match.Groups["body"].Value);
                var parsedParameters = DeserializeXmlParameters(parameters, functionName);

                // Add the `args_escaped` field we do this to indicate that it was created from non escaped code
                // so examples will not need to be escaped.
                parsedParameters["args_escaped"] = false;

                var adjustedJsonParameters = JsonConvert.SerializeObject(parsedParameters, Newtonsoft.Json.Formatting.None);
                functionCalls.Add((adjustedJsonParameters, functionName));
            }

            return functionCalls;
        }

        private static string ExtractXmlParameters(string body)
        {
            if (string.IsNullOrWhiteSpace(body))
            {
                return string.Empty;
            }

            var parameterBlock = Regex.Match(
                body,
                @"<parameters?\b[^>]*>(?<params>.*?)</parameters?\s*>",
                RegexOptions.Singleline | RegexOptions.IgnoreCase);
            if (parameterBlock.Success)
            {
                return parameterBlock.Groups["params"].Value;
            }

            if (Regex.IsMatch(body, @"<parameters?\b[^>]*/>", RegexOptions.IgnoreCase))
            {
                return string.Empty;
            }

            return body;
        }

        private Dictionary<string, object> DeserializeXmlParameters(string parameters, string functionName)
        {
            try
            {
                var doc = new XmlDocument();
                doc.LoadXml($"<parameters>{parameters}</parameters>");

                string jsonParameters = JsonConvert.SerializeXmlNode(doc.DocumentElement, Newtonsoft.Json.Formatting.None, true);
                var parsedParameters = JsonConvert.DeserializeObject<Dictionary<string, object>>(jsonParameters) ?? new();

                if (parsedParameters.TryGetValue("source_code", out var sourceCodeNode) && sourceCodeNode is Newtonsoft.Json.Linq.JObject sourceCodeObj)
                {
                    if (sourceCodeObj.TryGetValue("#cdata-section", out var cdataSection))
                    {
                        parsedParameters["source_code"] = cdataSection.ToString();
                    }
                }

                return parsedParameters;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(
                    "Repairing malformed XML parameters for function call '{FunctionName}': {Message}",
                    functionName,
                    ex.Message);
                return ParseXmlParametersTolerant(parameters);
            }
        }

        private static Dictionary<string, object> ParseXmlParametersTolerant(string parameters)
        {
            var parsedParameters = new Dictionary<string, object>();
            if (string.IsNullOrWhiteSpace(parameters))
            {
                return parsedParameters;
            }

            var parameterMatches = Regex.Matches(
                parameters,
                @"<(?<key>[A-Za-z_][\w.-]*)(?:\s[^>]*)?>(?<value>.*?)</\k<key>\s*>",
                RegexOptions.Singleline);
            foreach (Match match in parameterMatches)
            {
                var key = match.Groups["key"].Value;
                var value = match.Groups["value"].Value;
                var trimmedValue = value.Trim();
                if (trimmedValue.StartsWith("<![CDATA[", StringComparison.Ordinal) &&
                    trimmedValue.EndsWith("]]>", StringComparison.Ordinal))
                {
                    value = trimmedValue.Substring(9, trimmedValue.Length - 12);
                }
                else
                {
                    value = System.Net.WebUtility.HtmlDecode(value);
                }

                parsedParameters[key] = value;
            }

            return parsedParameters;
        }


        public virtual List<(string json, string functionName)> ParseInputForJson(string input)
        {
            var functionsCalls = new List<(string json, string functionName)>();
            if (input.Contains("FUNCTION RESPONSE:"))
            {
                functionsCalls.Add((input, ""));
                return functionsCalls;
            }
            string newLine = string.Empty;
            // bool foundStart = false;
            bool foundEnd = false;
            int startIndex = input.IndexOf('{');
            // If '{' is not found or is too far into the input, return the original input
            if (startIndex == -1)
            {
                functionsCalls.Add((input, ""));
                return functionsCalls;
            }
            newLine = input.Substring(startIndex);
            int lastClosingBraceIndex = newLine.LastIndexOf('}');
            if (lastClosingBraceIndex != -1)
            {
                newLine = newLine.Substring(0, lastClosingBraceIndex + 1);
                foundEnd = true;
            }
            if (foundEnd)
            {
                functionsCalls.Add((JsonSanitizer.RepairJson(newLine, _ignoreParameters), ""));
                return functionsCalls;
            }
            else
            {
                functionsCalls.Add((input, ""));
                return functionsCalls;
            }
        }

        protected static string NormalizeFunctionName(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
            var withoutPrefix = raw.StartsWith("functions.", StringComparison.OrdinalIgnoreCase)
                ? raw["functions.".Length..]
                : raw;

            return ToSnakeCase(withoutPrefix);
        }

        protected static string ToSnakeCase(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return string.Empty;

            var builder = new StringBuilder(value.Length + 8);
            char previous = '\0';

            foreach (var c in value)
            {
                if (char.IsUpper(c))
                {
                    if (builder.Length > 0 && previous != '_' && !char.IsUpper(previous))
                    {
                        builder.Append('_');
                    }
                    builder.Append(char.ToLowerInvariant(c));
                }
                else if (c == '-' || c == ' ')
                {
                    if (builder.Length > 0 && builder[^1] != '_')
                    {
                        builder.Append('_');
                    }
                }
                else
                {
                    builder.Append(c);
                }

                previous = c;
            }

            return builder.ToString();
        }

        protected virtual void Dispose(bool disposing)
        {
            if (_disposed) return;

            if (disposing)
            {
                // Dispose managed resources
                _cancellationTokenSource?.Dispose();
            }

            // Set fields to null
            _disposed = true;
        }

        public void Dispose()
        {
            Dispose(disposing: true);
            GC.SuppressFinalize(this);
        }

        ~TokenBroadcasterBase()
        {
            Dispose(disposing: false);
        }
    }
}
