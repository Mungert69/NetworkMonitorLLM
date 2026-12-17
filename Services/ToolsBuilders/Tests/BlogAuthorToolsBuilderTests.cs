using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using NetworkMonitor.Objects;
using NetworkMonitor.Objects.ServiceMessage;
using Xunit;

namespace NetworkMonitor.LLM.Services;

public class BlogAuthorToolsBuilderTests
{
    [Fact]
    public void FactoryResolvesBlogMonitorRoleToAuthorBuilderWithoutTools()
    {
        var factory = new ToolsBuilderFactory(
            NullLogger<ToolsBuilderFactory>.Instance,
            Mock.Of<IFunctionDefinitionRegistry>(),
            new MLParams(),
            new SystemParams { ServiceID = "blogmonitor", UserFacingServiceId = "monitor" });

        var builder = factory.Create("blogmonitor");

        var author = Assert.IsType<BlogAuthorToolsBuilder>(builder);
        Assert.NotNull(author.Tools);
        Assert.Empty(author.Tools);
        Assert.Empty(author.GetFunctionNames());
    }

    [Fact]
    public void PromptRequiresStructuredJsonAndContainsNoToolUse()
    {
        var builder = new BlogAuthorToolsBuilder();
        var messages = builder.GetSystemPrompt("2026-12-14T00:00:00Z", new LLMServiceObj(), "TurboLLM");

        var message = Assert.Single(messages);
        Assert.Equal("system", message.Role);
        Assert.Contains("exactly one JSON object", message.Content);
        Assert.Contains("Subsequent user messages may be repair requests", message.Content);
        Assert.Contains("complete corrected JSON object", message.Content);
        Assert.Contains("needs_evidence", message.Content);
        Assert.Contains("Do not call tools", message.Content);
        Assert.Contains("Do not fabricate", message.Content);
        Assert.Contains("plain English", message.Content);
        Assert.Contains("user-assistant layer", message.Content);
        Assert.Contains("technical tool layer", message.Content.ToLowerInvariant());
        Assert.Contains("Tools referenced", message.Content);
        Assert.Contains("meta commentary", message.Content);
    }
}
