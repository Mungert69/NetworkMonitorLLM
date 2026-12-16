using System.Collections.Generic;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;

namespace NetworkMonitor.LLM.Services;

public class TokenBroadcasterXmlParsingTests
{
    private sealed class TestBroadcaster : TokenBroadcasterBase
    {
        public TestBroadcaster()
            : base(
                Mock.Of<ILLMResponseProcessor>(),
                Mock.Of<ILogger>(),
                true,
                new HashSet<string>())
        {
        }
    }

    [Fact]
    public void ParseInputForXml_ToleratesMismatchedEmptyParameterClosingTag()
    {
        var broadcaster = new TestBroadcaster();
        const string input = "<function_call name=\"list_agent_flows\">\n<parameters>\n</parameter>\n</function_call>";

        var result = broadcaster.ParseInputForXml(input);

        var call = Assert.Single(result);
        Assert.Equal("list_agent_flows", call.functionName);
        using var doc = JsonDocument.Parse(call.json);
        Assert.False(doc.RootElement.GetProperty("args_escaped").GetBoolean());
        Assert.Single(doc.RootElement.EnumerateObject());
    }

    [Fact]
    public void ParseInputForXml_ToleratesMismatchedParameterClosingTagWithValues()
    {
        var broadcaster = new TestBroadcaster();
        const string input = "<function_call name=\"get_host_list\"><parameters><detail_response>true</detail_response></parameter></function_call>";

        var result = broadcaster.ParseInputForXml(input);

        var call = Assert.Single(result);
        Assert.Equal("get_host_list", call.functionName);
        using var doc = JsonDocument.Parse(call.json);
        Assert.Equal("true", doc.RootElement.GetProperty("detail_response").GetString());
        Assert.False(doc.RootElement.GetProperty("args_escaped").GetBoolean());
    }

    [Fact]
    public void ParseInputForXml_FallsBackToTolerantParseWhenParameterXmlIsInvalid()
    {
        var broadcaster = new TestBroadcaster();
        const string input = "<function_call name=\"run_busybox_command\"><parameters><command>echo a & b</command></parameters></function_call>";

        var result = broadcaster.ParseInputForXml(input);

        var call = Assert.Single(result);
        Assert.Equal("run_busybox_command", call.functionName);
        using var doc = JsonDocument.Parse(call.json);
        Assert.Equal("echo a & b", doc.RootElement.GetProperty("command").GetString());
    }
}
