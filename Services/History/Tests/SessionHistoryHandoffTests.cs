using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Betalgo.Ranul.OpenAI.ObjectModels.RequestModels;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;

namespace NetworkMonitor.LLM.Services;

public class SessionHistoryHandoffTests
{
    private readonly Mock<IHistoryStorage> _historyStorage = new();
    private readonly Mock<ILocalLlmSessionStore> _localLlmSessionStore = new();
    private readonly SessionHistoryHandoff _handoff;

    public SessionHistoryHandoffTests()
    {
        _handoff = new SessionHistoryHandoff(
            _historyStorage.Object,
            _localLlmSessionStore.Object,
            Mock.Of<ILogger<SessionHistoryHandoff>>());
    }

    [Fact]
    public async Task CopyAsync_CopiesHistoryToTargetWithoutTouchingSource()
    {
        const string sourceId = "conversation_user_TurboLLM";
        const string targetId = "conversation_user_ByokLLM";
        var source = new HistoryDisplayName
        {
            SessionId = sourceId,
            Name = "My chat",
            UserId = "user",
            LlmType = "TurboLLM",
            StartUnixTime = 100,
            History = new List<ChatMessage>
            {
                ChatMessage.FromUser("hello"),
                ChatMessage.FromAssistant("hi"),
            },
            HistorySequences = new List<long> { 4, 7 },
            NextHistorySequence = 9,
        };

        _historyStorage.Setup(s => s.LoadHistoryAsync(sourceId)).ReturnsAsync(source);
        _historyStorage.Setup(s => s.LoadHistoryAsync(targetId)).ReturnsAsync((HistoryDisplayName?)null);

        HistoryDisplayName? saved = null;
        _historyStorage
            .Setup(s => s.SaveHistoryAsync(It.IsAny<HistoryDisplayName>()))
            .Returns(Task.CompletedTask)
            .Callback<HistoryDisplayName>(history => saved = history);

        var result = await _handoff.CopyAsync(sourceId, targetId, "ByokLLM", "user");

        Assert.NotNull(result);
        Assert.NotNull(saved);
        Assert.Equal(targetId, saved!.SessionId);
        Assert.Equal("ByokLLM", saved.LlmType);
        Assert.Equal("My chat", saved.Name);
        Assert.Equal("user", saved.UserId);
        Assert.Equal(source.History.Count, saved.History.Count);
        Assert.Equal(new long[] { 4, 7 }, saved.HistorySequences);
        Assert.Equal(9L, saved.NextHistorySequence);

        // The source object is left exactly as it was.
        Assert.Equal(sourceId, source.SessionId);
        Assert.Equal("TurboLLM", source.LlmType);
        Assert.Equal(2, source.History.Count);
    }

    [Fact]
    public async Task CopyAsync_RefusesSessionForDifferentUser()
    {
        const string sourceId = "conversation_owner_TurboLLM";
        var source = new HistoryDisplayName
        {
            SessionId = sourceId,
            UserId = "owner",
            LlmType = "TurboLLM",
            History = new List<ChatMessage> { ChatMessage.FromUser("private") },
        };

        _historyStorage.Setup(s => s.LoadHistoryAsync(sourceId)).ReturnsAsync(source);

        var result = await _handoff.CopyAsync(
            sourceId,
            "conversation_attacker_ByokLLM",
            "ByokLLM",
            "attacker");

        Assert.Null(result);
        _historyStorage.Verify(s => s.SaveHistoryAsync(It.IsAny<HistoryDisplayName>()), Times.Never);
    }

    [Fact]
    public async Task CopyAsync_DoesNotOverwriteExistingTarget()
    {
        const string sourceId = "conversation_user_TurboLLM";
        const string targetId = "conversation_user_ByokLLM";
        var source = new HistoryDisplayName
        {
            SessionId = sourceId,
            UserId = "user",
            LlmType = "TurboLLM",
            History = new List<ChatMessage> { ChatMessage.FromUser("old") },
        };
        var existingTarget = new HistoryDisplayName
        {
            SessionId = targetId,
            UserId = "user",
            LlmType = "ByokLLM",
            History = new List<ChatMessage> { ChatMessage.FromUser("already here") },
        };

        _historyStorage.Setup(s => s.LoadHistoryAsync(sourceId)).ReturnsAsync(source);
        _historyStorage.Setup(s => s.LoadHistoryAsync(targetId)).ReturnsAsync(existingTarget);

        var result = await _handoff.CopyAsync(sourceId, targetId, "ByokLLM", "user");

        Assert.Same(existingTarget, result);
        _historyStorage.Verify(s => s.SaveHistoryAsync(It.IsAny<HistoryDisplayName>()), Times.Never);
    }
}
