using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Betalgo.Ranul.OpenAI.ObjectModels.RequestModels;
using Microsoft.Extensions.Logging;
using Moq;
using NetworkMonitor.Coordinator;
using NetworkMonitor.Objects;
using NetworkMonitor.Objects.Byok;
using NetworkMonitor.Objects.Repository;
using NetworkMonitor.Objects.ServiceMessage;
using Xunit;

namespace NetworkMonitor.LLM.Services;

public class LLMServiceTests
{
    [Fact]
    public async Task RemoveAllSessionIdProcesses_UnhostedSessionSucceedsWithoutPublishing()
    {
        var rabbit = new Mock<IRabbitRepo>(MockBehavior.Strict);
        var factory = new Mock<ILLMFactory>(MockBehavior.Strict);
        var service = CreateService(rabbit.Object, factory.Object, "monitor");

        var result = await service.RemoveAllSessionIdProcesses(new LLMServiceObj
        {
            SessionId = "old-conversation_user_TurboLLM"
        });

        Assert.True(result.Success);
        rabbit.VerifyNoOtherCalls();
        factory.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RemoveAllSessionIdProcesses_UnhostedSystemSessionPublishesAck()
    {
        var rabbit = new Mock<IRabbitRepo>(MockBehavior.Strict);
        rabbit.Setup(r => r.PublishAsync<LLMServiceObj>("llmSessionMessage", It.IsAny<LLMServiceObj>(), It.IsAny<string>()))
              .Returns(Task.CompletedTask);
        var factory = new Mock<ILLMFactory>(MockBehavior.Strict);
        var service = CreateService(rabbit.Object, factory.Object, "json_dynamic");
        var request = new LLMServiceObj
        {
            SessionId = "old-conversation_user_ByokLLM",
            IsSystemLlm = true
        };

        var result = await service.RemoveAllSessionIdProcesses(request);

        Assert.True(result.Success);
        Assert.True(request.ResultSuccess);
        Assert.Contains("No sessions to remove", request.ResultMessage);
        rabbit.Verify(r => r.PublishAsync<LLMServiceObj>("llmSessionMessage", request, It.IsAny<string>()), Times.Once);
        factory.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RemoveAllSessionIdProcesses_SystemLlmPublishesAck()
    {
        var rabbit = new Mock<IRabbitRepo>();
        rabbit.Setup(r => r.PublishAsync<LLMServiceObj>(It.IsAny<string>(), It.IsAny<LLMServiceObj>(), It.IsAny<string>()))
              .Returns(Task.CompletedTask);
        rabbit.Setup(r => r.PublishAsync(It.IsAny<string>(), It.IsAny<object>(), It.IsAny<string>()))
              .Returns(Task.CompletedTask);
        var factory = new Mock<ILLMFactory>();
        factory.Setup(f => f.LoadAllSessionsAsync()).ReturnsAsync(new ConcurrentDictionary<string, Session>());
        factory.SetupSet(f => f.Sessions = It.IsAny<ConcurrentDictionary<string, Session>>());
        factory.Setup(f => f.SaveHistoryForSessionAsync(It.IsAny<string>())).Returns(Task.CompletedTask);
        var service = CreateService(rabbit.Object, factory.Object, "json_dynamic");
        await service.Init();
        var sessions = GetSessions(service);
        var runner = new StubRunner { Type = "ByokLLM" };
        sessions["flow-1_ByokLLM"] = new Session { FullSessionId = "flow-1_ByokLLM", Runner = runner };

        var request = new LLMServiceObj
        {
            RequestSessionId = "flow-1",
            DestinationLlm = "json_dynamic",
            SourceLlm = "json_dynamic",
            SessionId = "flow-1_ByokLLM",
            IsSystemLlm = true
        };
        var result = await service.RemoveAllSessionIdProcesses(request);

        Assert.True(result.Success);
        Assert.True(request.ResultSuccess);
        Assert.Contains("Removed sessions", request.ResultMessage);
        rabbit.Verify(r => r.PublishAsync<LLMServiceObj>(
            "llmSessionMessage",
            It.Is<LLMServiceObj>(o => o.IsSystemLlm && o.ResultSuccess),
            It.IsAny<string>()), Times.Once);
    }

    [Fact]
    public async Task StartProcess_CreatesRunnerAndPublishesMessages()
    {
        var rabbit = new Mock<IRabbitRepo>();
        rabbit.Setup(r => r.PublishAsync<LLMServiceObj>(It.IsAny<string>(), It.IsAny<LLMServiceObj>(), It.IsAny<string>()))
              .Returns(Task.CompletedTask);
        rabbit.Setup(r => r.PublishAsync(It.IsAny<string>(), It.IsAny<object>(), It.IsAny<string>()))
              .Returns(Task.CompletedTask);

        var factory = new Mock<ILLMFactory>();
        var sessionsFromFactory = new ConcurrentDictionary<string, Session>();
        factory.Setup(f => f.LoadAllSessionsAsync()).ReturnsAsync(sessionsFromFactory);
        factory.SetupSet(f => f.Sessions = It.IsAny<ConcurrentDictionary<string, Session>>());

        var runner = new StubRunner { Type = "TurboLLM" };
        factory.Setup(f => f.CreateRunner("TurboLLM", It.IsAny<LLMServiceObj>()))
               .ReturnsAsync(runner);

        var service = CreateService(rabbit.Object, factory.Object, serviceId: "custom");
        await service.Init();

        var request = new LLMServiceObj
        {
            RequestSessionId = "sess",
            LLMRunnerType = "TurboLLM",
            UserInfo = new UserInfo { UserID = "user1" }
        };

        await service.StartProcess(request);

        Assert.True(runner.StartProcessCalled);
        Assert.Equal("sess_TurboLLM", request.SessionId);

        var sessions = GetSessions(service);
        Assert.True(sessions.ContainsKey("sess_TurboLLM"));

        // Startup notifications are suppressed; only the functional started
        // handshake is published, with explicit success fields for callers.
        Assert.True(request.ResultSuccess);
        Assert.Contains("Started", request.ResultMessage);
        Assert.Contains("Started", request.LlmMessage);
        rabbit.Verify(r => r.PublishAsync<LLMServiceObj>("llmServiceMessage", It.IsAny<LLMServiceObj>(), It.IsAny<string>()), Times.Never);
        rabbit.Verify(r => r.PublishAsync<LLMServiceObj>("llmServiceStarted", request, It.IsAny<string>()), Times.Once);
    }

    [Fact]
    public async Task StartProcess_ByokCiphertextIsCachedButNeverPublished()
    {
        var (service, rabbit, factory, _) = CreateConfiguredService();
        await service.Init();
        var runner = new StubRunner { Type = "ByokLLM" };
        factory.Setup(f => f.CreateRunner("ByokLLM", It.IsAny<LLMServiceObj>()))
               .ReturnsAsync(runner);

        var byok = new ByokLlmConfig
        {
            Provider = "openai",
            ChatCompletionsUrl = "https://api.openai.com/v1/chat/completions",
            EncryptedApiKey = "ciphertext-value",
        };
        var request = new LLMServiceObj
        {
            RequestSessionId = "byok",
            LLMRunnerType = "ByokLLM",
            Byok = byok,
            UserInfo = new UserInfo { UserID = "user1" }
        };

        await service.StartProcess(request);

        // The start message must not echo the ciphertext back to the service.
        Assert.Null(request.Byok);
        rabbit.Verify(
            r => r.PublishAsync<LLMServiceObj>(
                "llmServiceStarted",
                It.Is<LLMServiceObj>(o => o.Byok == null),
                It.IsAny<string>()),
            Times.Once);
        // Startup notifications are suppressed, so no llmServiceMessage is
        // published (and therefore no ciphertext can leak through one).
        rabbit.Verify(
            r => r.PublishAsync<LLMServiceObj>(
                "llmServiceMessage",
                It.Is<LLMServiceObj>(o => o.Byok == null),
                It.IsAny<string>()),
            Times.Never);

        // The session retains the encrypted config for runner recreation.
        var session = GetSessions(service)["byok_ByokLLM"];
        Assert.Same(byok, session.Byok);
    }

    [Fact]
    public async Task StartProcess_ByokConfigVersionChangeRecreatesRunner()
    {
        var (service, _, factory, _) = CreateConfiguredService();
        await service.Init();

        var firstRunner = new StubRunner { Type = "ByokLLM" };
        factory.Setup(f => f.CreateRunner("ByokLLM", It.IsAny<LLMServiceObj>()))
               .ReturnsAsync(firstRunner);
        var firstConfig = new ByokLlmConfig
        {
            Provider = "openai",
            ChatCompletionsUrl = "https://api.openai.com/v1/chat/completions",
            EncryptedApiKey = "ciphertext-v1",
            ConfigVersion = 1,
        };

        await service.StartProcess(new LLMServiceObj
        {
            RequestSessionId = "byok-change",
            LLMRunnerType = "ByokLLM",
            Byok = firstConfig,
            UserInfo = new UserInfo { UserID = "user1" }
        });

        var session = GetSessions(service)["byok-change_ByokLLM"];
        Assert.Same(firstRunner, session.Runner);
        Assert.Same(firstConfig, session.Byok);

        var secondRunner = new StubRunner { Type = "ByokLLM" };
        factory.Setup(f => f.CreateRunner("ByokLLM", It.IsAny<LLMServiceObj>()))
               .ReturnsAsync(secondRunner);
        var secondConfig = new ByokLlmConfig
        {
            Provider = "groq",
            ChatCompletionsUrl = "https://api.groq.com/openai/v1/chat/completions",
            EncryptedApiKey = "ciphertext-v2",
            ConfigVersion = 2,
        };

        await service.StartProcess(new LLMServiceObj
        {
            RequestSessionId = "byok-change",
            LLMRunnerType = "ByokLLM",
            Byok = secondConfig,
            UserInfo = new UserInfo { UserID = "user1" }
        });

        Assert.True(firstRunner.RemoveCalled);
        Assert.Same(secondRunner, session.Runner);
        Assert.Same(secondConfig, session.Byok);
    }

    [Fact]
    public async Task StartProcess_RecreatesRunnerForPersistedTestLlmSession()
    {
        var (service, _, factory, _) = CreateConfiguredService();
        await service.Init();
        var sessionId = "saved_user_TestLLM";
        var history = new HistoryDisplayName
        {
            SessionId = sessionId,
            Name = "Saved local conversation",
            LlmType = "TestLLM"
        };
        GetSessions(service)[sessionId] = new Session
        {
            FullSessionId = sessionId,
            HistoryDisplayName = history
        };
        var runner = new StubRunner { Type = "TestLLM" };
        factory.Setup(f => f.CreateRunner("TestLLM", It.IsAny<LLMServiceObj>())).ReturnsAsync(runner);

        await service.StartProcess(new LLMServiceObj
        {
            RequestSessionId = "saved_user",
            LLMRunnerType = "TestLLM"
        });

        var resumedSession = GetSessions(service)[sessionId];
        Assert.Same(runner, resumedSession.Runner);
        Assert.Same(history, resumedSession.HistoryDisplayName);
        Assert.True(runner.StartProcessCalled);
    }

    [Fact]
    public async Task StartProcess_DuplicateStartsForSameSession_CreateOnlyOneRunner()
    {
        var (service, _, factory, _) = CreateConfiguredService();
        await service.Init();
        var runner = new StubRunner { Type = "TestLLM" };
        factory.Setup(f => f.CreateRunner("TestLLM", It.IsAny<LLMServiceObj>())).ReturnsAsync(runner);

        await Task.WhenAll(
            service.StartProcess(new LLMServiceObj { RequestSessionId = "same", LLMRunnerType = "TestLLM" }),
            service.StartProcess(new LLMServiceObj { RequestSessionId = "same", LLMRunnerType = "TestLLM" }));

        factory.Verify(f => f.CreateRunner("TestLLM", It.IsAny<LLMServiceObj>()), Times.Once);
        Assert.Same(runner, GetSessions(service)["same_TestLLM"].Runner);
    }

    [Fact]
    public async Task StopRequest_ReturnsErrorWhenSessionMissing()
    {
        var (service, rabbit, _, _) = CreateConfiguredService();
        await service.Init();

        var result = await service.StopRequest(new LLMServiceObj { SessionId = "missing" });

        Assert.False(result.Success);
        Assert.Contains("Could not find session", result.Message);
        rabbit.Verify(r => r.PublishAsync<LLMServiceObj>("llmServiceMessage", It.IsAny<LLMServiceObj>(), It.IsAny<string>()), Times.Once);
    }

    [Fact]
    public async Task StopRequest_WhenRunnerPresent_HaltsOutput()
    {
        var (service, rabbit, _, _) = CreateConfiguredService();
        await service.Init();

        var runner = new StubRunner { Type = "TurboLLM" };
        var sessions = GetSessions(service);
        sessions["sess_TurboLLM"] = new Session
        {
            FullSessionId = "sess_TurboLLM",
            Runner = runner,
            HistoryDisplayName = new HistoryDisplayName { LlmType = "TurboLLM" }
        };

        var obj = new LLMServiceObj { SessionId = "sess_TurboLLM" };
        var result = await service.StopRequest(obj);

        Assert.True(result.Success);
        Assert.True(runner.StopRequested);
        rabbit.Verify(r => r.PublishAsync<LLMServiceObj>("llmServiceMessage", It.IsAny<LLMServiceObj>(), It.IsAny<string>()), Times.Once);
    }

    [Fact]
    public async Task SendInputAndGetResponse_WhenRunnerStarting_ReturnsWaitMessage()
    {
        var (service, rabbit, _, _) = CreateConfiguredService();
        await service.Init();

        var runner = new StubRunner { StateStarting = true, StateReady = false };
        var sessions = GetSessions(service);
        sessions["sess_TurboLLM"] = new Session
        {
            FullSessionId = "sess_TurboLLM",
            Runner = runner
        };

        var obj = new LLMServiceObj { SessionId = "sess_TurboLLM" };
        var result = await service.SendInputAndGetResponse(obj);

        Assert.False(result.Success);
        Assert.Contains("starting", result.Message, StringComparison.OrdinalIgnoreCase);
        rabbit.Verify(r => r.PublishAsync<LLMServiceObj>("llmServiceMessage", It.IsAny<LLMServiceObj>(), It.IsAny<string>()), Times.Once);
    }

    [Fact]
    public async Task RemoveAllSessionIdProcesses_SavesHistoryAndStopsRunners()
    {
        var (service, rabbit, factory, _) = CreateConfiguredService();
        factory.Setup(f => f.SaveHistoryForSessionAsync(It.IsAny<string>())).Returns(Task.CompletedTask);
        await service.Init();

        var sessions = GetSessions(service);
        var runner1 = new StubRunner { Type = "TurboLLM" };
        var runner2 = new StubRunner { Type = "HugLLM" };
        sessions["base_TurboLLM"] = new Session { FullSessionId = "base_TurboLLM", Runner = runner1, Byok = new ByokLlmConfig { EncryptedApiKey = "ciphertext" }, HistoryDisplayName = new HistoryDisplayName { LlmType = "TurboLLM" } };
        sessions["base_HugLLM"] = new Session { FullSessionId = "base_HugLLM", Runner = runner2, HistoryDisplayName = new HistoryDisplayName { LlmType = "HugLLM" } };

        var obj = new LLMServiceObj { SessionId = "base_TurboLLM" };
        var result = await service.RemoveAllSessionIdProcesses(obj);

        Assert.True(result.Success);
        factory.Verify(f => f.SaveHistoryForSessionAsync("base_TurboLLM"), Times.Once);
        factory.Verify(f => f.SaveHistoryForSessionAsync("base_HugLLM"), Times.Once);
        Assert.True(runner1.RemoveCalled);
        Assert.True(runner2.RemoveCalled);
        Assert.Null(sessions["base_TurboLLM"].Runner);
        Assert.Null(sessions["base_TurboLLM"].Byok);
        Assert.Null(sessions["base_HugLLM"].Runner);
        rabbit.Verify(r => r.PublishAsync<LLMServiceObj>("llmSessionMessage", It.IsAny<LLMServiceObj>(), It.IsAny<string>()), Times.Once);
    }

    private static (LLMService service, Mock<IRabbitRepo> rabbit, Mock<ILLMFactory> factory, ConcurrentDictionary<string, Session> initialSessions) CreateConfiguredService(string serviceId = "custom")
    {
        var rabbit = new Mock<IRabbitRepo>();
        rabbit.Setup(r => r.PublishAsync<LLMServiceObj>(It.IsAny<string>(), It.IsAny<LLMServiceObj>(), It.IsAny<string>()))
              .Returns(Task.CompletedTask);
        rabbit.Setup(r => r.PublishAsync(It.IsAny<string>(), It.IsAny<object>(), It.IsAny<string>()))
              .Returns(Task.CompletedTask);

        var factory = new Mock<ILLMFactory>();
        var sessions = new ConcurrentDictionary<string, Session>();
        factory.Setup(f => f.LoadAllSessionsAsync()).ReturnsAsync(sessions);
        factory.SetupSet(f => f.Sessions = It.IsAny<ConcurrentDictionary<string, Session>>());

        var service = CreateService(rabbit.Object, factory.Object, serviceId);
        return (service, rabbit, factory, sessions);
    }

    private static LLMService CreateService(IRabbitRepo rabbitRepo, ILLMFactory factory, string serviceId)
    {
        var logger = Mock.Of<ILogger<LLMService>>();
        var systemParams = new SystemParams { ServiceID = serviceId };
        var mlParams = new MLParams();
        var provider = new Mock<IServiceProvider>();
        provider.Setup(p => p.GetService(It.IsAny<Type>())).Returns((object?)null);

        return new LLMService(
            logger,
            rabbitRepo,
            systemParams,
            mlParams,
            provider.Object,
            factory,
            Mock.Of<ISessionHistoryHandoff>());
    }

    private static ConcurrentDictionary<string, Session> GetSessions(LLMService service)
    {
        var field = typeof(LLMService).GetField("_sessions", BindingFlags.NonPublic | BindingFlags.Instance)!;
        return (ConcurrentDictionary<string, Session>)field.GetValue(service)!;
    }

    private sealed class StubRunner : ILLMRunner
    {
        public string Type { get; set; } = "TurboLLM";
        public bool StateReady { get; set; } = true;
        public bool StateStarting { get; set; } = false;
        public bool StateFailed { get; set; } = false;
        public bool Enabled { get; set; } = true;
        public bool StartProcessCalled { get; private set; }
        public bool StopRequested { get; private set; }
        public bool RemoveCalled { get; private set; }
        public LLMServiceObj? LastSendInput { get; private set; }
        public int LlmLoad { get; set; }

        public bool IsStateReady => StateReady;
        public bool IsStateStarting => StateStarting;
        public bool IsStateFailed => StateFailed;
        public bool IsEnabled => Enabled;

        public event Action<int, string>? LoadChanged
        {
            add { }
            remove { }
        }

        public event Func<string, LLMServiceObj, Task>? OnUserMessage
        {
            add { }
            remove { }
        }

        public event Func<LLMServiceObj, Task>? SendHistory
        {
            add { }
            remove { }
        }

        public event Func<string, LLMServiceObj, Task>? RemoveSavedSession
        {
            add { }
            remove { }
        }

        public Task StartProcess(LLMServiceObj serviceObj)
        {
            StartProcessCalled = true;
            return Task.CompletedTask;
        }

        public Task SendInputAndGetResponse(LLMServiceObj serviceObj)
        {
            LastSendInput = serviceObj;
            return Task.CompletedTask;
        }

        public Task RemoveProcess(string sessionId)
        {
            RemoveCalled = true;
            return Task.CompletedTask;
        }

        public Task StopRequest(string sessionId)
        {
            StopRequested = true;
            return Task.CompletedTask;
        }
    }
}
