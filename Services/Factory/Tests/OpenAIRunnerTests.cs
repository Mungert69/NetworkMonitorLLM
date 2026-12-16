using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using Betalgo.Ranul.OpenAI.ObjectModels.RequestModels;
using Betalgo.Ranul.OpenAI.ObjectModels.ResponseModels;
using Betalgo.Ranul.OpenAI.ObjectModels.SharedModels;
using Betalgo.Ranul.OpenAI.Tokenizer.GPT3;
using Microsoft.Extensions.Logging;
using Moq;
using NetworkMonitor.Coordinator;
using NetworkMonitor.Objects;
using NetworkMonitor.Objects.ServiceMessage;
using Xunit;

namespace NetworkMonitor.LLM.Services;

public class OpenAIRunnerTests
{
    [Fact]
    public void CountTokensForMessage_CountsToolCallArgumentsButNotToolName()
    {
        const string arguments = "{\"host\":\"example.net\",\"port\":443}";
        var message = new ChatMessage
        {
            Role = "assistant",
            ToolCalls = new List<ToolCall>
            {
                new()
                {
                    Type = "function",
                    FunctionCall = new FunctionCall
                    {
                        Name = "a_tool_name_that_must_not_affect_the_budget",
                        Arguments = arguments
                    }
                }
            }
        };

        var method = typeof(OpenAIRunner).GetMethod(
            "CountTokensForMessage",
            BindingFlags.NonPublic | BindingFlags.Static);

        Assert.NotNull(method);
        var tokenCount = Assert.IsType<int>(method!.Invoke(null, new object[] { message }));

        Assert.Equal(TokenizerGpt3.TokenCount(arguments), tokenCount);
    }

    private sealed class FakeToolsBuilder : IToolsBuilder
    {
        public FakeToolsBuilder(bool includesMemoryExpert = true)
        {
            if (includesMemoryExpert)
            {
                Tools.Add(new ToolDefinition
                {
                    Type = "function",
                    Function = new FunctionDefinition { Name = "call_memory_expert" }
                });
            }
        }

        public List<ToolDefinition> Tools { get; } = new();

        public List<ChatMessage> GetSystemPrompt(string currentTime, LLMServiceObj serviceObj, string llmType) =>
            new() { ChatMessage.FromSystem("") };

        public List<ChatMessage> GetResumeSystemPrompt(string currentTime, LLMServiceObj serviceObj, string llmType) =>
            new() { ChatMessage.FromSystem("") };

        public string GetFunctionNamesAsString(string separator = ", ") => string.Empty;
    }

    private sealed class FakeLlmApi : ILLMApi
    {
        public LLMConfig Config { get; } = new();
        public int SystemPromptCount { get; } = 1;

        public Task<ChatCompletionCreateResponseSuccess> CreateCompletionAsync(
            List<ChatMessage> messages,
            int maxTokens,
            LLMServiceObj serviceObj)
        {
            return Task.FromResult(new ChatCompletionCreateResponseSuccess
            {
                Success = true,
                Response = new ChatCompletionCreateResponse
                {
                    Choices = new List<ChatChoiceResponse>()
                }
            });
        }

        public List<ChatMessage> GetSystemPrompt(string currentTime, LLMServiceObj serviceObj, bool noThink = false) =>
            new() { ChatMessage.FromSystem("") };

        public List<ChatMessage> GetResumeSystemPrompt(string currentTime, LLMServiceObj serviceObj) =>
            new() { ChatMessage.FromSystem("") };

        public string GetFunctionNamesAsString(string separator = ", ") => string.Empty;

        public string WrapFunctionResponse(string name, string funcStr) => funcStr;
    }

    [Fact]
    public async Task SendInputAndGetResponse_WhenCompletionHasNoChoices_EmitsError()
    {
        var logger = new Mock<ILogger<OpenAIRunner>>();
        var responseProcessor = new Mock<ILLMResponseProcessor>();
        responseProcessor.SetupGet(r => r.RabbitRepo).Returns(Mock.Of<NetworkMonitor.Objects.Repository.IRabbitRepo>());
        responseProcessor.Setup(r => r.ProcessLLMOutputError(It.IsAny<LLMServiceObj>()))
            .Returns(Task.CompletedTask);
        var capturedMessages = new List<string>();
        responseProcessor.Setup(r => r.ProcessLLMOutput(It.IsAny<LLMServiceObj>()))
            .Callback<LLMServiceObj>(obj => capturedMessages.Add(obj.LlmMessage ?? string.Empty))
            .Returns(Task.CompletedTask);
        responseProcessor.Setup(r => r.UpdateTokensUsed(It.IsAny<LLMServiceObj>()))
            .Returns(Task.CompletedTask);

        var toolsFactory = new Mock<IToolsBuilderFactory>();
        toolsFactory.Setup(t => t.Create(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<bool>(), It.IsAny<string>(), It.IsAny<string>()))
            .Returns(new FakeToolsBuilder());

        var mlParams = new MLParams
        {
            LlmProvider = "OpenAI",
            LlmOpenAICtxSize = 4096,
            LlmCtxRatio = 4,
            MaxFunctionCallsInARow = 3
        };
        var systemParams = new SystemParams
        {
            ServiceID = "monitor",
            ServiceAuthKey = "auth"
        };

        var serviceObj = new LLMServiceObj
        {
            UserInput = "hello",
            SessionId = "session-1",
            RequestSessionId = "req-1",
            LLMRunnerType = "TurboLLM",
            IsSystemLlm = false,
            SourceLlm = "monitor",
            DestinationLlm = "expert",
            UserInfo = new UserInfo { AccountType = "Default" }
        };

        var runner = new OpenAIRunner(
            logger.Object,
            responseProcessor.Object,
            null!,
            systemParams,
            mlParams,
            serviceObj,
            null,
            Mock.Of<IAudioGenerator>(),
            false,
            new List<ChatMessage>(),
            Mock.Of<IQueryCoordinator>(),
            toolsFactory.Object);

        var llmApiField = typeof(OpenAIRunner).GetField("_llmApi", BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(llmApiField);
        llmApiField!.SetValue(runner, new FakeLlmApi());

        await runner.SendInputAndGetResponse(serviceObj);

        responseProcessor.Verify(r => r.ProcessLLMOutputError(It.IsAny<LLMServiceObj>()), Times.Once);
    }

    [Fact]
    public async Task SendInputAndGetResponse_WhenCompletionFailsWithNoError_EmitsError()
    {
        var logger = new Mock<ILogger<OpenAIRunner>>();
        var responseProcessor = new Mock<ILLMResponseProcessor>();
        responseProcessor.SetupGet(r => r.RabbitRepo).Returns(Mock.Of<NetworkMonitor.Objects.Repository.IRabbitRepo>());
        responseProcessor.Setup(r => r.ProcessLLMOutputError(It.IsAny<LLMServiceObj>()))
            .Returns(Task.CompletedTask);
        var capturedMessages = new List<string>();
        responseProcessor.Setup(r => r.ProcessLLMOutput(It.IsAny<LLMServiceObj>()))
            .Callback<LLMServiceObj>(obj => capturedMessages.Add(obj.LlmMessage ?? string.Empty))
            .Returns(Task.CompletedTask);
        responseProcessor.Setup(r => r.UpdateTokensUsed(It.IsAny<LLMServiceObj>()))
            .Returns(Task.CompletedTask);

        var toolsFactory = new Mock<IToolsBuilderFactory>();
        toolsFactory.Setup(t => t.Create(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<bool>(), It.IsAny<string>(), It.IsAny<string>()))
            .Returns(new FakeToolsBuilder());

        var mlParams = new MLParams
        {
            LlmProvider = "OpenAI",
            LlmOpenAICtxSize = 4096,
            LlmCtxRatio = 4,
            MaxFunctionCallsInARow = 3
        };
        var systemParams = new SystemParams
        {
            ServiceID = "monitor",
            ServiceAuthKey = "auth"
        };

        var serviceObj = new LLMServiceObj
        {
            UserInput = "hello",
            SessionId = "session-1",
            RequestSessionId = "req-1",
            LLMRunnerType = "TurboLLM",
            IsSystemLlm = false,
            SourceLlm = "monitor",
            DestinationLlm = "expert",
            UserInfo = new UserInfo { AccountType = "Default" }
        };

        var runner = new OpenAIRunner(
            logger.Object,
            responseProcessor.Object,
            null!,
            systemParams,
            mlParams,
            serviceObj,
            null,
            Mock.Of<IAudioGenerator>(),
            false,
            new List<ChatMessage>(),
            Mock.Of<IQueryCoordinator>(),
            toolsFactory.Object);

        var llmApiField = typeof(OpenAIRunner).GetField("_llmApi", BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(llmApiField);
        llmApiField!.SetValue(runner, new FailingLlmApi());

        await runner.SendInputAndGetResponse(serviceObj);

        responseProcessor.Verify(r => r.ProcessLLMOutputError(It.IsAny<LLMServiceObj>()), Times.Once);
    }

    [Fact]
    public async Task SendInputAndGetResponse_WhenStopCompletionIsEmpty_DoesNotPersistBlankAssistantMessage()
    {
        var history = new List<ChatMessage>();
        var runner = CreateRunner(new MLParams());
        var llmApiField = typeof(OpenAIRunner).GetField("_llmApi", BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(llmApiField);
        llmApiField!.SetValue(runner, new FinishReasonLlmApi("stop"));

        var historyField = typeof(OpenAIRunner).GetField("_history", BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(historyField);
        historyField!.SetValue(runner, history);

        await runner.SendInputAndGetResponse(CreateServiceObject("hello"));

        Assert.DoesNotContain(history, message =>
            message.Role == "assistant" &&
            string.IsNullOrWhiteSpace(message.Content) &&
            !(message.ToolCalls?.Any() ?? false));
    }

    [Fact]
    public async Task SendInputAndGetResponse_WhenEmptyStopCompletionIsTransient_RetriesAndUsesRecoveredResponse()
    {
        var outputs = new List<string>();
        var responseProcessor = new Mock<ILLMResponseProcessor>();
        responseProcessor.SetupGet(r => r.RabbitRepo).Returns(Mock.Of<NetworkMonitor.Objects.Repository.IRabbitRepo>());
        responseProcessor.Setup(r => r.ProcessLLMOutput(It.IsAny<LLMServiceObj>()))
            .Callback<LLMServiceObj>(obj => outputs.Add(obj.LlmMessage ?? string.Empty))
            .Returns(Task.CompletedTask);
        responseProcessor.Setup(r => r.ProcessLLMOutputError(It.IsAny<LLMServiceObj>()))
            .Returns(Task.CompletedTask);
        responseProcessor.Setup(r => r.UpdateTokensUsed(It.IsAny<LLMServiceObj>()))
            .Returns(Task.CompletedTask);

        var api = new SequencedLlmApi(
            EmptyStopCompletion(),
            CompletionWithAssistantContent("recovered"));
        var history = new List<ChatMessage>();
        var runner = CreateRunnerWithApi(responseProcessor.Object, api, history: history);

        await runner.SendInputAndGetResponse(CreateServiceObject("hello"));

        Assert.Equal(2, api.Calls);
        Assert.Contains(outputs, message => message.Contains("recovered", StringComparison.Ordinal));
        Assert.Contains(history, message =>
            message.Role == "assistant" && message.Content == "recovered");
        Assert.DoesNotContain(history, message =>
            message.Role == "assistant" &&
            string.IsNullOrWhiteSpace(message.Content) &&
            !(message.ToolCalls?.Any() ?? false));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SendInputAndGetResponse_WhenEmptyStopCompletionPersists_CompletesWithError(bool isSystemLlm)
    {
        var outputs = new List<string>();
        var errors = new List<string>();
        var responseProcessor = new Mock<ILLMResponseProcessor>();
        responseProcessor.SetupGet(r => r.RabbitRepo).Returns(Mock.Of<NetworkMonitor.Objects.Repository.IRabbitRepo>());
        responseProcessor.Setup(r => r.ProcessLLMOutput(It.IsAny<LLMServiceObj>()))
            .Callback<LLMServiceObj>(obj => outputs.Add(obj.LlmMessage ?? string.Empty))
            .Returns(Task.CompletedTask);
        responseProcessor.Setup(r => r.ProcessLLMOutputError(It.IsAny<LLMServiceObj>()))
            .Callback<LLMServiceObj>(obj => errors.Add(obj.LlmMessage ?? string.Empty))
            .Returns(Task.CompletedTask);
        responseProcessor.Setup(r => r.UpdateTokensUsed(It.IsAny<LLMServiceObj>()))
            .Returns(Task.CompletedTask);

        var api = new SequencedLlmApi(EmptyStopCompletion());
        var runner = CreateRunnerWithApi(responseProcessor.Object, api, isSystemLlm);
        var serviceObj = CreateServiceObject("hello");
        serviceObj.IsSystemLlm = isSystemLlm;

        await runner.SendInputAndGetResponse(serviceObj);

        Assert.Equal(2, api.Calls);
        if (isSystemLlm)
        {
            Assert.Contains(errors, message => message.Contains("empty response", StringComparison.OrdinalIgnoreCase));
            Assert.Empty(outputs);
        }
        else
        {
            Assert.Contains(outputs, message => message.Contains("empty response", StringComparison.OrdinalIgnoreCase));
            Assert.Empty(errors);
        }
    }

    [Fact]
    public void SanitizeMessagesForCompletion_RemovesOnlyEmptyAssistantMessagesWithoutToolCalls()
    {
        var runner = CreateRunner(new MLParams());
        var messages = new List<ChatMessage>
        {
            ChatMessage.FromAssistant(""),
            new ChatMessage
            {
                Role = "assistant",
                Content = "",
                ToolCalls = new List<ToolCall> { new() { Id = "call-1", Type = "function" } }
            }
        };

        var sanitizeMethod = typeof(OpenAIRunner).GetMethod(
            "SanitizeMessagesForCompletion",
            BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(sanitizeMethod);
        sanitizeMethod!.Invoke(runner, new object[] { messages });

        Assert.Single(messages);
        Assert.Equal("call-1", messages[0].ToolCalls![0].Id);
    }

    [Fact]
    public void NormalizeSystemMessagesForCompletion_WhenLaterSystemMessagesAreDisabled_ConvertsOnlyLaterMessages()
    {
        var runner = CreateRunner(new MLParams { LlmAllowSystemMessagesAfterFirst = false });
        var messages = new List<ChatMessage>
        {
            ChatMessage.FromSystem("primary prompt"),
            ChatMessage.FromSystem("second primary prompt"),
            ChatMessage.FromUser("hello"),
            ChatMessage.FromSystem("RAG result"),
            ChatMessage.FromAssistant("answer"),
            ChatMessage.FromSystem("resume context")
        };

        var normalizeMethod = typeof(OpenAIRunner).GetMethod(
            "NormalizeSystemMessagesForCompletion",
            BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(normalizeMethod);
        normalizeMethod!.Invoke(runner, new object[] { messages });

        Assert.Equal("system", messages[0].Role);
        Assert.Equal("system", messages[1].Role);
        Assert.Equal("user", messages[3].Role);
        Assert.Equal("[Runtime guidance]\nRAG result", messages[3].Content);
        Assert.Equal("user", messages[5].Role);
        Assert.Equal("[Runtime guidance]\nresume context", messages[5].Content);
    }

    [Fact]
    public void NormalizeSystemMessagesForCompletion_WhenLaterSystemMessagesAreAllowed_LeavesHistoryUnchanged()
    {
        var runner = CreateRunner(new MLParams { LlmAllowSystemMessagesAfterFirst = true });
        var messages = new List<ChatMessage>
        {
            ChatMessage.FromSystem("primary prompt"),
            ChatMessage.FromUser("hello"),
            ChatMessage.FromSystem("RAG result")
        };

        var normalizeMethod = typeof(OpenAIRunner).GetMethod(
            "NormalizeSystemMessagesForCompletion",
            BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(normalizeMethod);
        normalizeMethod!.Invoke(runner, new object[] { messages });

        Assert.Equal("system", messages[2].Role);
        Assert.Equal("RAG result", messages[2].Content);
    }

    [Fact]
    public void AppendArchiveReferenceToOutboundSystemMessage_AppendsOnlyToOutboundFirstSystemMessage()
    {
        var runner = CreateRunner(new MLParams());
        var sequenceState = new HistorySequenceState();
        sequenceState.Initialize(new long[] { 4, 5 }, 6, 2);
        var sequenceField = typeof(OpenAIRunner).GetField(
            "_historySequences",
            BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(sequenceField);
        sequenceField!.SetValue(runner, sequenceState);

        var serviceObj = CreateServiceObject("hello");
        serviceObj.DestinationLlm = serviceObj.SourceLlm;
        var messages = new List<ChatMessage>
        {
            ChatMessage.FromSystem("primary prompt"),
            ChatMessage.FromSystem("second system prompt"),
            ChatMessage.FromUser("hello")
        };
        var storedFirstSystemMessage = messages[0];

        var appendMethod = typeof(OpenAIRunner).GetMethod(
            "AppendArchiveReferenceToOutboundSystemMessage",
            BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(appendMethod);
        appendMethod!.Invoke(runner, new object[] { messages, serviceObj });

        Assert.NotSame(storedFirstSystemMessage, messages[0]);
        Assert.Equal("primary prompt", storedFirstSystemMessage.Content);
        Assert.Contains("Conversation archive reference:", messages[0].Content);
        Assert.Contains("Session: session-normalize-1", messages[0].Content);
        Assert.Contains("Archived turn sequences: 0–3", messages[0].Content);
        Assert.Contains("current user question", messages[0].Content);
        Assert.Contains("concise, evidence-based summary", messages[0].Content);
        Assert.Equal("second system prompt", messages[1].Content);
    }

    [Fact]
    public void AppendArchiveReferenceToOutboundSystemMessage_WithoutMemoryExpertTool_LeavesMessagesUnchanged()
    {
        var runner = CreateRunner(new MLParams(), new FakeToolsBuilder(includesMemoryExpert: false));
        var sequenceState = new HistorySequenceState();
        sequenceState.Initialize(new long[] { 4, 5 }, 6, 2);
        var sequenceField = typeof(OpenAIRunner).GetField(
            "_historySequences",
            BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(sequenceField);
        sequenceField!.SetValue(runner, sequenceState);

        var serviceObj = CreateServiceObject("hello");
        serviceObj.DestinationLlm = serviceObj.SourceLlm;
        var messages = new List<ChatMessage> { ChatMessage.FromSystem("primary prompt") };
        var storedSystemMessage = messages[0];

        var appendMethod = typeof(OpenAIRunner).GetMethod(
            "AppendArchiveReferenceToOutboundSystemMessage",
            BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(appendMethod);
        appendMethod!.Invoke(runner, new object[] { messages, serviceObj });

        Assert.Same(storedSystemMessage, messages[0]);
        Assert.DoesNotContain("Conversation archive reference:", messages[0].Content);
    }

    [Theory]
    [InlineData("length", "truncated")]
    [InlineData("content_filter", "blocked")]
    public async Task SendInputAndGetResponse_WhenFinishReasonIsNotStop_EmitsNotice(string finishReason, string expectedFragment)
    {
        var logger = new Mock<ILogger<OpenAIRunner>>();
        var responseProcessor = new Mock<ILLMResponseProcessor>();
        responseProcessor.SetupGet(r => r.RabbitRepo).Returns(Mock.Of<NetworkMonitor.Objects.Repository.IRabbitRepo>());
        responseProcessor.Setup(r => r.ProcessLLMOutputError(It.IsAny<LLMServiceObj>()))
            .Returns(Task.CompletedTask);
        var capturedMessages = new List<string>();
        responseProcessor.Setup(r => r.ProcessLLMOutput(It.IsAny<LLMServiceObj>()))
            .Callback<LLMServiceObj>(obj => capturedMessages.Add(obj.LlmMessage ?? string.Empty))
            .Returns(Task.CompletedTask);
        responseProcessor.Setup(r => r.UpdateTokensUsed(It.IsAny<LLMServiceObj>()))
            .Returns(Task.CompletedTask);

        var toolsFactory = new Mock<IToolsBuilderFactory>();
        toolsFactory.Setup(t => t.Create(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<bool>(), It.IsAny<string>(), It.IsAny<string>()))
            .Returns(new FakeToolsBuilder());

        var mlParams = new MLParams
        {
            LlmProvider = "OpenAI",
            LlmOpenAICtxSize = 4096,
            LlmCtxRatio = 4,
            MaxFunctionCallsInARow = 3
        };
        var systemParams = new SystemParams
        {
            ServiceID = "monitor",
            ServiceAuthKey = "auth"
        };

        var serviceObj = new LLMServiceObj
        {
            UserInput = "hello",
            SessionId = "session-1",
            RequestSessionId = "req-1",
            LLMRunnerType = "TurboLLM",
            IsSystemLlm = false,
            SourceLlm = "monitor",
            DestinationLlm = "expert",
            UserInfo = new UserInfo { AccountType = "Default" }
        };

        var runner = new OpenAIRunner(
            logger.Object,
            responseProcessor.Object,
            null!,
            systemParams,
            mlParams,
            serviceObj,
            null,
            Mock.Of<IAudioGenerator>(),
            false,
            new List<ChatMessage>(),
            Mock.Of<IQueryCoordinator>(),
            toolsFactory.Object);

        var llmApiField = typeof(OpenAIRunner).GetField("_llmApi", BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(llmApiField);
        llmApiField!.SetValue(runner, new FinishReasonLlmApi(finishReason));

        await runner.SendInputAndGetResponse(serviceObj);

        Assert.Contains(capturedMessages, msg => msg.Contains(expectedFragment));
    }

    [Fact]
    public async Task SendInputAndGetResponse_WhenSystemLlmFinishReasonLength_ReturnsTruncationError()
    {
        var logger = new Mock<ILogger<OpenAIRunner>>();
        var responseProcessor = new Mock<ILLMResponseProcessor>();
        responseProcessor.SetupGet(r => r.RabbitRepo).Returns(Mock.Of<NetworkMonitor.Objects.Repository.IRabbitRepo>());
        string? capturedErrorMessage = null;
        bool? capturedErrorSuccess = null;
        responseProcessor.Setup(r => r.ProcessLLMOutputError(It.IsAny<LLMServiceObj>()))
            .Callback<LLMServiceObj>(obj =>
            {
                capturedErrorMessage = obj.LlmMessage;
                capturedErrorSuccess = obj.ResultSuccess;
            })
            .Returns(Task.CompletedTask);
        responseProcessor.Setup(r => r.ProcessLLMOutput(It.IsAny<LLMServiceObj>()))
            .Returns(Task.CompletedTask);
        responseProcessor.Setup(r => r.UpdateTokensUsed(It.IsAny<LLMServiceObj>()))
            .Returns(Task.CompletedTask);

        var toolsFactory = new Mock<IToolsBuilderFactory>();
        toolsFactory.Setup(t => t.Create(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<bool>(), It.IsAny<string>(), It.IsAny<string>()))
            .Returns(new FakeToolsBuilder());

        var mlParams = new MLParams
        {
            LlmProvider = "OpenAI",
            LlmOpenAICtxSize = 4096,
            LlmCtxRatio = 4,
            MaxFunctionCallsInARow = 3
        };
        var systemParams = new SystemParams
        {
            ServiceID = "monitor",
            ServiceAuthKey = "auth"
        };

        var serviceObj = new LLMServiceObj
        {
            UserInput = "hello",
            SessionId = "session-system-length",
            RequestSessionId = "req-system-length",
            LLMRunnerType = "TurboLLM",
            IsSystemLlm = true,
            SourceLlm = "json_dynamic",
            DestinationLlm = "json_dynamic",
            UserInfo = new UserInfo { AccountType = "Default" }
        };

        var runner = new OpenAIRunner(
            logger.Object,
            responseProcessor.Object,
            null!,
            systemParams,
            mlParams,
            serviceObj,
            null,
            Mock.Of<IAudioGenerator>(),
            false,
            new List<ChatMessage>(),
            Mock.Of<IQueryCoordinator>(),
            toolsFactory.Object);

        var llmApiField = typeof(OpenAIRunner).GetField("_llmApi", BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(llmApiField);
        llmApiField!.SetValue(runner, new FinishReasonLlmApi("length"));

        await runner.SendInputAndGetResponse(serviceObj);

        Assert.NotNull(capturedErrorMessage);
        Assert.False(capturedErrorSuccess);
        Assert.Contains("response token limit", capturedErrorMessage);
        Assert.Contains("finish_reason=length", capturedErrorMessage);
    }

    [Fact]
    public async Task SendInputAndGetResponse_WhenFinishReasonLengthWithToolCalls_DoesNotExecuteToolCalls()
    {
        var logger = new Mock<ILogger<OpenAIRunner>>();
        var responseProcessor = new Mock<ILLMResponseProcessor>();
        responseProcessor.SetupGet(r => r.RabbitRepo).Returns(Mock.Of<NetworkMonitor.Objects.Repository.IRabbitRepo>());
        responseProcessor.Setup(r => r.ProcessLLMOutputError(It.IsAny<LLMServiceObj>()))
            .Returns(Task.CompletedTask);
        var capturedMessages = new List<string>();
        responseProcessor.Setup(r => r.ProcessLLMOutput(It.IsAny<LLMServiceObj>()))
            .Callback<LLMServiceObj>(obj => capturedMessages.Add(obj.LlmMessage ?? string.Empty))
            .Returns(Task.CompletedTask);
        responseProcessor.Setup(r => r.ProcessFunctionCall(It.IsAny<LLMServiceObj>()))
            .Returns(Task.CompletedTask);
        responseProcessor.Setup(r => r.UpdateTokensUsed(It.IsAny<LLMServiceObj>()))
            .Returns(Task.CompletedTask);

        var toolsFactory = new Mock<IToolsBuilderFactory>();
        toolsFactory.Setup(t => t.Create(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<bool>(), It.IsAny<string>(), It.IsAny<string>()))
            .Returns(new FakeToolsBuilder());

        var mlParams = new MLParams
        {
            LlmProvider = "OpenAI",
            LlmOpenAICtxSize = 4096,
            LlmCtxRatio = 4,
            MaxFunctionCallsInARow = 3
        };
        var systemParams = new SystemParams
        {
            ServiceID = "monitor",
            ServiceAuthKey = "auth"
        };

        var serviceObj = new LLMServiceObj
        {
            UserInput = "hello",
            SessionId = "session-length-tool",
            RequestSessionId = "req-length-tool",
            LLMRunnerType = "TurboLLM",
            IsSystemLlm = false,
            SourceLlm = "monitor",
            DestinationLlm = "expert",
            UserInfo = new UserInfo { AccountType = "Default" }
        };

        var runner = new OpenAIRunner(
            logger.Object,
            responseProcessor.Object,
            null!,
            systemParams,
            mlParams,
            serviceObj,
            null,
            Mock.Of<IAudioGenerator>(),
            false,
            new List<ChatMessage>(),
            Mock.Of<IQueryCoordinator>(),
            toolsFactory.Object);

        var llmApiField = typeof(OpenAIRunner).GetField("_llmApi", BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(llmApiField);
        llmApiField!.SetValue(runner, new FinishReasonLlmApi("length", includeToolCalls: true));

        await runner.SendInputAndGetResponse(serviceObj);

        Assert.Contains(capturedMessages, msg => msg.Contains("truncated"));
        responseProcessor.Verify(r => r.ProcessFunctionCall(It.IsAny<LLMServiceObj>()), Times.Never);
    }

    [Fact]
    public void TruncateTokens_PreservesHead_RespectsBudget_AndRemovesOrphans()
    {
        var logger = new Mock<ILogger<OpenAIRunner>>();
        var responseProcessor = new Mock<ILLMResponseProcessor>();
        responseProcessor.SetupGet(r => r.RabbitRepo).Returns(Mock.Of<NetworkMonitor.Objects.Repository.IRabbitRepo>());

        var toolsFactory = new Mock<IToolsBuilderFactory>();
        toolsFactory.Setup(t => t.Create(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<bool>(), It.IsAny<string>(), It.IsAny<string>()))
            .Returns(new FakeToolsBuilder());

        var mlParams = new MLParams
        {
            LlmProvider = "OpenAI",
            LlmOpenAICtxSize = 4096,
            LlmCtxRatio = 4,
            MaxFunctionCallsInARow = 3
        };
        var systemParams = new SystemParams
        {
            ServiceID = "monitor",
            ServiceAuthKey = "auth"
        };

        var serviceObj = new LLMServiceObj
        {
            UserInput = "hello",
            SessionId = "session-truncate-1",
            RequestSessionId = "req-truncate-1",
            LLMRunnerType = "TurboLLM",
            IsSystemLlm = false,
            SourceLlm = "monitor",
            DestinationLlm = "expert",
            UserInfo = new UserInfo { AccountType = "Default" }
        };

        var runner = new OpenAIRunner(
            logger.Object,
            responseProcessor.Object,
            null!,
            systemParams,
            mlParams,
            serviceObj,
            null,
            Mock.Of<IAudioGenerator>(),
            false,
            new List<ChatMessage>(),
            Mock.Of<IQueryCoordinator>(),
            toolsFactory.Object);

        var llmApiField = typeof(OpenAIRunner).GetField("_llmApi", BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(llmApiField);
        llmApiField!.SetValue(runner, new TwoHeadLlmApi());

        var promptTokensField = typeof(OpenAIRunner).GetField("_promptTokens", BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(promptTokensField);
        promptTokensField!.SetValue(runner, 12);

        var history = new List<ChatMessage>
        {
            ChatMessage.FromSystem("system head keep"),
            ChatMessage.FromSystem("n-shot head keep"),
            ChatMessage.FromUser("old user message one one one one one one one one one"),
            new ChatMessage
            {
                Role = "assistant",
                Content = "assistant calling tool for old context",
                ToolCalls = new List<ToolCall>
                {
                    new ToolCall
                    {
                        Id = "call-1",
                        Type = "function",
                        FunctionCall = new FunctionCall
                        {
                            Name = "lookup",
                            Arguments = "{\"key\":\"value\"}"
                        }
                    }
                }
            },
            new ChatMessage
            {
                Role = "tool",
                ToolCallId = "call-1",
                Content = "tool response payload payload payload payload payload"
            },
            ChatMessage.FromUser("old user message two two two two two two two"),
            new ChatMessage
            {
                Role = "tool",
                ToolCallId = "orphan-call",
                Content = "orphan tool payload must be removed"
            },
            ChatMessage.FromAssistant("latest assistant message kept when possible")
        };

        var truncateMethod = typeof(OpenAIRunner).GetMethod("TruncateTokens", BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(truncateMethod);
        truncateMethod!.Invoke(runner, new object[] { history, serviceObj });

        Assert.True(history.Count >= 2);
        Assert.Equal("system", history[0].Role);
        Assert.Equal("system", history[1].Role);

        Assert.DoesNotContain(history, m => m.Role == "tool" && m.ToolCallId == "orphan-call");

        var calculateMethod = typeof(OpenAIRunner).GetMethod("CalculateTokens", BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(calculateMethod);
        var totalTokens = (int)calculateMethod!.Invoke(runner, new object[] { history })!;
        Assert.True(totalTokens <= 12);
    }

    [Fact]
    public async Task ExpertStatusThenFinalResponse_PreservesPendingCallUntilFinalResponse()
    {
        var runner = CreateRunner(new MLParams { MaxFunctionCallsInARow = 3 });
        var api = new RecordingLlmApi();
        var llmApiField = typeof(OpenAIRunner).GetField("_llmApi", BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(llmApiField);
        llmApiField!.SetValue(runner, api);

        const string messageId = "root123";
        const string functionCallId = "call_1";
        var pendingCallsField = typeof(OpenAIRunner).GetField(
            "_pendingFunctionCalls",
            BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(pendingCallsField);
        var pendingCalls = Assert.IsType<System.Collections.Concurrent.ConcurrentDictionary<string, ChatMessage>>(
            pendingCallsField!.GetValue(runner));
        pendingCalls[messageId] = new ChatMessage
        {
            Role = "assistant",
            ToolCalls = new List<ToolCall>
            {
                new()
                {
                    Id = functionCallId,
                    Type = "function",
                    FunctionCall = new FunctionCall
                    {
                        Name = "call_security_expert",
                        Arguments = "{\"message\":\"run long scan\"}"
                    }
                }
            }
        };

        var status = CreateServiceObject("expert is still running");
        status.SourceLlm = "monitor";
        status.DestinationLlm = "monitor";
        status.MessageID = messageId;
        status.FunctionCallId = functionCallId;
        status.FunctionName = "call_security_expert";
        status.SetAsResponseStatus();

        await runner.SendInputAndGetResponse(status);

        Assert.True(pendingCalls.ContainsKey(messageId));
        Assert.Single(api.Requests);
        Assert.Contains(api.Requests[0], message =>
            message.Content?.Contains("expert is still running", StringComparison.Ordinal) == true);

        var finalResponse = CreateServiceObject("real expert result");
        finalResponse.SourceLlm = "monitor";
        finalResponse.DestinationLlm = "monitor";
        finalResponse.MessageID = messageId;
        finalResponse.FunctionCallId = functionCallId;
        finalResponse.FunctionName = "call_security_expert";
        finalResponse.SetAsResponseComplete();

        await runner.SendInputAndGetResponse(finalResponse);

        Assert.False(pendingCalls.ContainsKey(messageId));
        Assert.Equal(2, api.Requests.Count);
        Assert.Contains(api.Requests[1], message =>
            message.Content?.Contains("real expert result", StringComparison.Ordinal) == true);
    }

    [Fact]
    public void Constructor_SystemLlmUsesConfiguredSystemContextOverride()
    {
        var mlParams = new MLParams { LlmSystemOpenAICtxSize = 8192 };
        var runner = CreateRunner(mlParams, openAiCtxSize: 16384, isSystemLlm: true);

        var maxTokensField = typeof(OpenAIRunner).GetField("_maxTokens", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var responseTokensField = typeof(OpenAIRunner).GetField("_responseTokens", BindingFlags.NonPublic | BindingFlags.Instance)!;

        Assert.Equal(8192, (int)maxTokensField.GetValue(runner)!);
        Assert.Equal(2048, (int)responseTokensField.GetValue(runner)!);
    }

    private static OpenAIRunner CreateRunner(MLParams mlParams, IToolsBuilder? toolsBuilder = null, int openAiCtxSize = 4096, bool isSystemLlm = false)
    {
        mlParams.LlmProvider = "OpenAI";
        mlParams.LlmOpenAICtxSize = openAiCtxSize;
        mlParams.LlmCtxRatio = 4;

        var logger = new Mock<ILogger<OpenAIRunner>>();
        var responseProcessor = new Mock<ILLMResponseProcessor>();
        responseProcessor.SetupGet(r => r.RabbitRepo)
            .Returns(Mock.Of<NetworkMonitor.Objects.Repository.IRabbitRepo>());
        responseProcessor.Setup(r => r.ProcessLLMOutput(It.IsAny<LLMServiceObj>())).Returns(Task.CompletedTask);
        responseProcessor.Setup(r => r.ProcessLLMOutputError(It.IsAny<LLMServiceObj>())).Returns(Task.CompletedTask);
        responseProcessor.Setup(r => r.ProcessLLMOutputInChunks(It.IsAny<LLMServiceObj>())).Returns(Task.CompletedTask);
        responseProcessor.Setup(r => r.UpdateTokensUsed(It.IsAny<LLMServiceObj>())).Returns(Task.CompletedTask);

        var toolsFactory = new Mock<IToolsBuilderFactory>();
        toolsFactory.Setup(t => t.Create(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<bool>(), It.IsAny<string>(), It.IsAny<string>()))
            .Returns(toolsBuilder ?? new FakeToolsBuilder());

        var serviceObj = CreateServiceObject("hello");
        serviceObj.IsSystemLlm = isSystemLlm;

        return new OpenAIRunner(
            logger.Object,
            responseProcessor.Object,
            null!,
            new SystemParams { ServiceID = "monitor", ServiceAuthKey = "auth" },
            mlParams,
            serviceObj,
            null,
            Mock.Of<IAudioGenerator>(),
            false,
            new List<ChatMessage>(),
            Mock.Of<IQueryCoordinator>(),
            toolsFactory.Object);
    }

    private static LLMServiceObj CreateServiceObject(string userInput)
    {
        return new LLMServiceObj
        {
            UserInput = userInput,
            SessionId = "session-normalize-1",
            RequestSessionId = "req-normalize-1",
            LLMRunnerType = "TurboLLM",
            SourceLlm = "monitor",
            DestinationLlm = "expert",
            UserInfo = new UserInfo { AccountType = "Default" }
        };
    }

    private static OpenAIRunner CreateRunnerWithApi(ILLMResponseProcessor responseProcessor, ILLMApi llmApi, bool isSystemLlm = false, List<ChatMessage>? history = null)
    {
        var mlParams = new MLParams
        {
            LlmProvider = "OpenAI",
            LlmOpenAICtxSize = 4096,
            LlmCtxRatio = 4,
            MaxFunctionCallsInARow = 3
        };
        var toolsFactory = new Mock<IToolsBuilderFactory>();
        toolsFactory.Setup(t => t.Create(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<bool>(), It.IsAny<string>(), It.IsAny<string>()))
            .Returns(new FakeToolsBuilder());

        var serviceObj = CreateServiceObject("hello");
        serviceObj.IsSystemLlm = isSystemLlm;

        var queryCoordinator = new Mock<IQueryCoordinator>();
        queryCoordinator.Setup(q => q.AddSystemRag(It.IsAny<string>(), It.IsAny<List<ChatMessage>>()))
            .Returns(Task.CompletedTask);

        var runner = new OpenAIRunner(
            Mock.Of<ILogger<OpenAIRunner>>(),
            responseProcessor,
            null!,
            new SystemParams { ServiceID = "monitor", ServiceAuthKey = "auth" },
            mlParams,
            serviceObj,
            null,
            Mock.Of<IAudioGenerator>(),
            false,
            history ?? new List<ChatMessage>(),
            queryCoordinator.Object,
            toolsFactory.Object);

        var llmApiField = typeof(OpenAIRunner).GetField("_llmApi", BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(llmApiField);
        llmApiField!.SetValue(runner, llmApi);
        return runner;
    }

    private static List<ChatMessage> GetRunnerHistory(OpenAIRunner runner)
    {
        var historyField = typeof(OpenAIRunner).GetField("_history", BindingFlags.NonPublic | BindingFlags.Instance);
        Assert.NotNull(historyField);
        return (List<ChatMessage>)historyField!.GetValue(runner)!;
    }

    private static ChatCompletionCreateResponseSuccess EmptyStopCompletion() =>
        CompletionWithAssistantContent(string.Empty);

    private static ChatCompletionCreateResponseSuccess CompletionWithAssistantContent(string content)
    {
        return new ChatCompletionCreateResponseSuccess
        {
            Success = true,
            Response = new ChatCompletionCreateResponse
            {
                Choices = new List<ChatChoiceResponse>
                {
                    new()
                    {
                        FinishReason = "stop",
                        Message = ChatMessage.FromAssistant(content)
                    }
                },
                Usage = new UsageResponse
                {
                    PromptTokens = 1,
                    CompletionTokens = 0,
                    TotalTokens = 1
                }
            }
        };
    }

    private sealed class SequencedLlmApi : ILLMApi
    {
        private readonly IReadOnlyList<ChatCompletionCreateResponseSuccess> _responses;

        public SequencedLlmApi(params ChatCompletionCreateResponseSuccess[] responses)
        {
            _responses = responses;
        }

        public LLMConfig Config { get; } = new();
        public int SystemPromptCount { get; } = 1;
        public List<List<ChatMessage>> Requests { get; } = new();
        public int Calls => Requests.Count;

        public Task<ChatCompletionCreateResponseSuccess> CreateCompletionAsync(
            List<ChatMessage> messages,
            int maxTokens,
            LLMServiceObj serviceObj)
        {
            Requests.Add(messages.ToList());
            var index = Math.Min(Requests.Count - 1, _responses.Count - 1);
            return Task.FromResult(_responses[index]);
        }

        public List<ChatMessage> GetSystemPrompt(string currentTime, LLMServiceObj serviceObj, bool noThink = false) =>
            new() { ChatMessage.FromSystem("") };

        public List<ChatMessage> GetResumeSystemPrompt(string currentTime, LLMServiceObj serviceObj) =>
            new() { ChatMessage.FromSystem("") };

        public string GetFunctionNamesAsString(string separator = ", ") => string.Empty;

        public string WrapFunctionResponse(string name, string funcStr) => funcStr;
    }

    private sealed class FailingLlmApi : ILLMApi
    {
        public LLMConfig Config { get; } = new();
        public int SystemPromptCount { get; } = 1;

        public Task<ChatCompletionCreateResponseSuccess> CreateCompletionAsync(
            List<ChatMessage> messages,
            int maxTokens,
            LLMServiceObj serviceObj)
        {
            return Task.FromResult(new ChatCompletionCreateResponseSuccess
            {
                Success = false,
                Response = new ChatCompletionCreateResponse()
            });
        }

        public List<ChatMessage> GetSystemPrompt(string currentTime, LLMServiceObj serviceObj, bool noThink = false) =>
            new() { ChatMessage.FromSystem("") };

        public List<ChatMessage> GetResumeSystemPrompt(string currentTime, LLMServiceObj serviceObj) =>
            new() { ChatMessage.FromSystem("") };

        public string GetFunctionNamesAsString(string separator = ", ") => string.Empty;

        public string WrapFunctionResponse(string name, string funcStr) => funcStr;
    }

    private sealed class TwoHeadLlmApi : ILLMApi
    {
        public LLMConfig Config { get; } = new();
        public int SystemPromptCount { get; } = 2;

        public Task<ChatCompletionCreateResponseSuccess> CreateCompletionAsync(
            List<ChatMessage> messages,
            int maxTokens,
            LLMServiceObj serviceObj)
        {
            return Task.FromResult(new ChatCompletionCreateResponseSuccess
            {
                Success = true,
                Response = new ChatCompletionCreateResponse
                {
                    Choices = new List<ChatChoiceResponse>()
                }
            });
        }

        public List<ChatMessage> GetSystemPrompt(string currentTime, LLMServiceObj serviceObj, bool noThink = false) =>
            new() { ChatMessage.FromSystem("") };

        public List<ChatMessage> GetResumeSystemPrompt(string currentTime, LLMServiceObj serviceObj) =>
            new() { ChatMessage.FromSystem("") };

        public string GetFunctionNamesAsString(string separator = ", ") => string.Empty;

        public string WrapFunctionResponse(string name, string funcStr) => funcStr;
    }

    private sealed class FinishReasonLlmApi : ILLMApi
    {
        private readonly string _finishReason;
        private readonly bool _includeToolCalls;

        public FinishReasonLlmApi(string finishReason, bool includeToolCalls = false)
        {
            _finishReason = finishReason;
            _includeToolCalls = includeToolCalls;
        }

        public LLMConfig Config { get; } = new();
        public int SystemPromptCount { get; } = 1;

        public Task<ChatCompletionCreateResponseSuccess> CreateCompletionAsync(
            List<ChatMessage> messages,
            int maxTokens,
            LLMServiceObj serviceObj)
        {
            return Task.FromResult(new ChatCompletionCreateResponseSuccess
            {
                Success = true,
                Response = new ChatCompletionCreateResponse
                {
                    Choices = new List<ChatChoiceResponse>
                    {
                        new ChatChoiceResponse
                        {
                            FinishReason = _finishReason,
                            Message = new ChatMessage
                            {
                                Role = "assistant",
                                Content = "",
                                ToolCalls = _includeToolCalls
                                    ? new List<ToolCall>
                                    {
                                        new()
                                        {
                                            Type = "function",
                                            Id = "call_length_partial",
                                            FunctionCall = new FunctionCall
                                            {
                                                Name = "run_openssl",
                                                Arguments = "{\"target\":\"example.com\"}"
                                            }
                                        }
                                    }
                                    : null
                            }
                        }
                    }
                }
            });
        }

        public List<ChatMessage> GetSystemPrompt(string currentTime, LLMServiceObj serviceObj, bool noThink = false) =>
            new() { ChatMessage.FromSystem("") };

        public List<ChatMessage> GetResumeSystemPrompt(string currentTime, LLMServiceObj serviceObj) =>
            new() { ChatMessage.FromSystem("") };

        public string GetFunctionNamesAsString(string separator = ", ") => string.Empty;

        public string WrapFunctionResponse(string name, string funcStr) => funcStr;
    }

    private sealed class RecordingLlmApi : ILLMApi
    {
        public LLMConfig Config { get; } = new();
        public int SystemPromptCount { get; } = 1;
        public List<List<ChatMessage>> Requests { get; } = new();

        public Task<ChatCompletionCreateResponseSuccess> CreateCompletionAsync(
            List<ChatMessage> messages,
            int maxTokens,
            LLMServiceObj serviceObj)
        {
            Requests.Add(messages.Select(message => new ChatMessage
            {
                Role = message.Role,
                Content = message.Content,
                ToolCallId = message.ToolCallId,
                Name = message.Name,
                ToolCalls = message.ToolCalls
            }).ToList());

            return Task.FromResult(new ChatCompletionCreateResponseSuccess
            {
                Success = true,
                Response = new ChatCompletionCreateResponse
                {
                    Choices = new List<ChatChoiceResponse>
                    {
                        new()
                        {
                            FinishReason = "stop",
                            Message = ChatMessage.FromAssistant("acknowledged")
                        }
                    }
                }
            });
        }

        public List<ChatMessage> GetSystemPrompt(string currentTime, LLMServiceObj serviceObj, bool noThink = false) =>
            new() { ChatMessage.FromSystem("") };

        public List<ChatMessage> GetResumeSystemPrompt(string currentTime, LLMServiceObj serviceObj) =>
            new() { ChatMessage.FromSystem("") };

        public string GetFunctionNamesAsString(string separator = ", ") => string.Empty;

        public string WrapFunctionResponse(string name, string funcStr) => funcStr;
    }
}
