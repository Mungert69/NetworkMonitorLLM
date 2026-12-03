using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Betalgo.Ranul.OpenAI.ObjectModels.RequestModels;
using Microsoft.Extensions.Logging;
using Newtonsoft.Json;

namespace NetworkMonitor.LLM.Services;

/// <summary>
/// Copies a runner-scoped conversation into a different runner-scoped session.
/// The source session is never modified or removed. This service knows only
/// about durable history and session identity; runner, replay and transport
/// concerns stay outside it.
/// </summary>
public interface ISessionHistoryHandoff
{
    Task<HistoryDisplayName?> CopyAsync(
        string sourceSessionId,
        string targetSessionId,
        string targetRunnerType,
        string targetUserId,
        CancellationToken cancellationToken = default);
}

public sealed class SessionHistoryHandoff : ISessionHistoryHandoff
{
    private readonly IHistoryStorage _historyStorage;
    private readonly ILocalLlmSessionStore _localLlmSessionStore;
    private readonly ILogger<SessionHistoryHandoff> _logger;

    public SessionHistoryHandoff(
        IHistoryStorage historyStorage,
        ILocalLlmSessionStore localLlmSessionStore,
        ILogger<SessionHistoryHandoff> logger)
    {
        _historyStorage = historyStorage;
        _localLlmSessionStore = localLlmSessionStore;
        _logger = logger;
    }

    public async Task<HistoryDisplayName?> CopyAsync(
        string sourceSessionId,
        string targetSessionId,
        string targetRunnerType,
        string targetUserId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(sourceSessionId)
            || string.IsNullOrWhiteSpace(targetSessionId)
            || string.IsNullOrWhiteSpace(targetRunnerType)
            || string.IsNullOrWhiteSpace(targetUserId))
        {
            _logger.LogWarning(
                "History handoff skipped because a required argument was empty. Source {SourceSessionId}, target {TargetSessionId}, runner {RunnerType}, user {UserId}",
                sourceSessionId,
                targetSessionId,
                targetRunnerType,
                targetUserId);
            return null;
        }

        cancellationToken.ThrowIfCancellationRequested();

        var source = await LoadAsync(sourceSessionId, cancellationToken);
        if (source == null)
        {
            _logger.LogWarning(
                "History handoff could not find source session {SourceSessionId}",
                sourceSessionId);
            return null;
        }

        var sourceUserId = string.IsNullOrWhiteSpace(source.UserId)
            ? ExtractUserId(sourceSessionId)
            : source.UserId;
        if (!string.Equals(sourceUserId, targetUserId, StringComparison.Ordinal))
        {
            _logger.LogWarning(
                "History handoff refused to copy session {SourceSessionId} owned by {SourceUserId} into user {TargetUserId}.",
                sourceSessionId,
                sourceUserId,
                targetUserId);
            return null;
        }

        var existingTarget = await LoadAsync(targetSessionId, cancellationToken);
        if (existingTarget != null)
        {
            _logger.LogInformation(
                "History handoff left existing target session {TargetSessionId} unchanged.",
                targetSessionId);
            return existingTarget;
        }

        var copy = new HistoryDisplayName
        {
            SessionId = targetSessionId,
            LlmType = targetRunnerType,
            Name = source.Name,
            UserId = sourceUserId,
            StartUnixTime = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            History = CloneHistory(source.History),
            HistorySequences = source.HistorySequences?.ToList() ?? new List<long>(),
            NextHistorySequence = source.NextHistorySequence,
        };

        await SaveAsync(copy, targetRunnerType, cancellationToken);
        _logger.LogInformation(
            "Copied {MessageCount} history messages from {SourceSessionId} to {TargetSessionId} for {RunnerType}.",
            copy.History.Count,
            sourceSessionId,
            targetSessionId,
            targetRunnerType);

        return copy;
    }

    private async Task<HistoryDisplayName?> LoadAsync(
        string sessionId,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var runnerType = ExtractRunnerType(sessionId);
        if (RunnerSessionProfiles.For(runnerType).UsesLocalPersistentContext)
        {
            var local = await _localLlmSessionStore.LoadAsync(sessionId);
            if (local != null) return local;
        }

        return await _historyStorage.LoadHistoryAsync(sessionId);
    }

    private Task SaveAsync(
        HistoryDisplayName history,
        string runnerType,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        return RunnerSessionProfiles.For(runnerType).UsesLocalPersistentContext
            ? _localLlmSessionStore.SaveAsync(history)
            : _historyStorage.SaveHistoryAsync(history);
    }

    private static List<ChatMessage> CloneHistory(List<ChatMessage>? history)
    {
        if (history == null || history.Count == 0) return new List<ChatMessage>();

        var json = JsonConvert.SerializeObject(history);
        return JsonConvert.DeserializeObject<List<ChatMessage>>(json) ?? new List<ChatMessage>();
    }

    private static string ExtractRunnerType(string sessionId)
    {
        var separator = sessionId.LastIndexOf('_');
        return separator >= 0 && separator < sessionId.Length - 1
            ? sessionId.Substring(separator + 1)
            : string.Empty;
    }

    private static string ExtractUserId(string sessionId)
    {
        var parts = sessionId.Split('_');
        return parts.Length >= 3 ? parts[1] : string.Empty;
    }
}
