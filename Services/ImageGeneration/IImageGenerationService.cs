using System.Threading;
using System.Threading.Tasks;
using NetworkMonitor.Objects;

namespace NetworkMonitor.LLM.Services.ImageGeneration;

/// <summary>
/// Application-facing image generation service used by the LLM Rabbit
/// handler. Kept separate from the chat/completion LLM runner pipeline.
/// </summary>
public interface IImageGenerationService
{
    bool IsConfigured { get; }

    Task<ImageGenerationResult> GenerateAsync(
        ImageGenerationRequest request,
        CancellationToken cancellationToken = default);
}
