using System.Collections.Generic;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;

namespace NetworkMonitor.LLM.Services;

public class TokenBroadcasterFinishReasonTests
{
    private sealed class TestBroadcaster : TokenBroadcasterBase
    {
        public TestBroadcaster()
            : base(
                Mock.Of<ILLMResponseProcessor>(),
                Mock.Of<ILogger>(),
                false,
                new HashSet<string>())
        {
        }

        public string ParseStreamChunk(string line) => ConvertToContent(line);
    }

    [Fact]
    public void ConvertToContent_CapturesStreamFinishReason()
    {
        var broadcaster = new TestBroadcaster();
        const string line = "data: {\"choices\":[{\"delta\":{\"content\":\"piece\"},\"finish_reason\":\"length\"}]}";

        var content = broadcaster.ParseStreamChunk(line);

        Assert.Equal("piece", content);
        Assert.Equal("length", broadcaster.FinishReason);
    }
}
