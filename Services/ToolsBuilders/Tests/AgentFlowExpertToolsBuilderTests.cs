using System;
using System.Linq;
using System.IO;
using System.Text.Json;
using Moq;
using NetworkMonitor.Objects.ServiceMessage;
using Xunit;

namespace NetworkMonitor.LLM.Services;

public class AgentFlowExpertToolsBuilderTests
{
    [Fact]
    public void GetSystemPrompt_UsesTheDeployedCanonicalAgentGraphSchema()
    {
        var registry = new Mock<IFunctionDefinitionRegistry>();
        registry.Setup(value => value.GetFilteredFunctionCatalogJson(true)).Returns("[]");
        var builder = new AgentFlowExpertToolsBuilder(registry.Object);

        var prompt = Assert.Single(builder.GetSystemPrompt(
            "2026-08-04T00:00:00Z", new LLMServiceObj(), "TestLLM")).Content
            ?? throw new InvalidOperationException("Agent-flow system prompt was empty.");
        var schemaPath = Path.Combine(AppContext.BaseDirectory, "Schemas", "agent_schema.json");
        var schema = File.ReadAllText(schemaPath).Trim();

        Assert.Contains(schema, prompt);
        Assert.Contains("runtimeInputs", prompt);
        Assert.True(prompt.IndexOf("4. PROMPT AND PLACEHOLDER RULES", StringComparison.Ordinal) <
                    prompt.IndexOf("7. EXECUTION AND STORAGE", StringComparison.Ordinal));
        Assert.Contains("When composing a flow document for add_agent_flow", prompt);
        Assert.DoesNotContain("Reply with exactly one JSON object", prompt);
        Assert.Contains("requires only validates that a key exists in state", prompt);
        Assert.Contains("Every key listed in requires must appear as a matching {{key}} placeholder", prompt);
        Assert.Contains("Do not mention required keys as bare words without braces", prompt);
        Assert.Contains("pass it with a placeholder", prompt);
        Assert.Contains("9. OUTPUT CONTRACTS AND RESPONSE BUDGET", prompt);
        Assert.Contains("Raw tool output is valid and may be required", prompt);
        Assert.Contains("response-token budget", prompt);
    }

    [Fact]
    public void AgentFlowNShot_ContainsAValidFlowCreationToolCall()
    {
        var messages = NShotPromptFactory.GetStaticPrompt("agentflow");
        var addCalls = messages
            .SelectMany(message => message.ToolCalls ?? [])
            .Where(toolCall => toolCall.FunctionCall?.Name == "add_agent_flow")
            .ToList();
        Assert.Equal(3, addCalls.Count);

        var argumentsJson = addCalls[0].FunctionCall?.Arguments
            ?? throw new InvalidOperationException("Agent-flow n-shot did not include tool-call arguments.");
        using var arguments = JsonDocument.Parse(argumentsJson);
        var root = arguments.RootElement;
        Assert.Equal("quick-scan", root.GetProperty("flow_name").GetString());

        var flowJson = root.GetProperty("json").GetString()
            ?? throw new InvalidOperationException("Agent-flow n-shot did not include flow JSON.");
        using var flow = JsonDocument.Parse(flowJson);
        var flowRoot = flow.RootElement;
        Assert.Equal(1, flowRoot.GetProperty("version").GetInt32());
        Assert.Equal("get_targets", flowRoot.GetProperty("startNode").GetString());
        Assert.True(flowRoot.GetProperty("initState").TryGetProperty("agent_location", out _));

        var nodes = flowRoot.GetProperty("nodes").EnumerateArray().ToList();
        Assert.Equal(2, nodes.Count);
        Assert.All(nodes, node => Assert.True(node.TryGetProperty("outputs", out _)));
        var nmapPrompt = nodes[1].GetProperty("promptTemplate").GetString() ?? string.Empty;
        Assert.Contains("run_nmap", nmapPrompt);
        Assert.Contains("Raw output is allowed", nmapPrompt);
        Assert.Contains("response budget", nmapPrompt);
        Assert.Contains("response budget", flowRoot.GetProperty("toolSpecs")[0].GetProperty("systemPrompt").GetString());

        var parameterizedArgumentsJson = addCalls[1].FunctionCall?.Arguments
            ?? throw new InvalidOperationException("Parameterized agent-flow n-shot did not include tool-call arguments.");
        using var parameterizedArguments = JsonDocument.Parse(parameterizedArgumentsJson);
        var parameterizedRoot = parameterizedArguments.RootElement;
        Assert.Equal("target-security-recon", parameterizedRoot.GetProperty("flow_name").GetString());

        var parameterizedFlowJson = parameterizedRoot.GetProperty("json").GetString()
            ?? throw new InvalidOperationException("Parameterized agent-flow n-shot did not include flow JSON.");
        using var parameterizedFlow = JsonDocument.Parse(parameterizedFlowJson);
        var parameterizedFlowRoot = parameterizedFlow.RootElement;
        Assert.Equal("target", Assert.Single(parameterizedFlowRoot.GetProperty("runtimeInputs").EnumerateArray()).GetString());
        Assert.False(parameterizedFlowRoot.GetProperty("initState").TryGetProperty("target", out _));

        var parameterizedNodes = parameterizedFlowRoot.GetProperty("nodes").EnumerateArray().ToList();
        Assert.Contains("open_services", parameterizedNodes[1].GetProperty("requires").EnumerateArray().Select(value => value.GetString()));
        Assert.Contains("hardening_guidance", parameterizedNodes[2].GetProperty("requires").EnumerateArray().Select(value => value.GetString()));

        var runCall = Assert.Single(
            messages.SelectMany(message => message.ToolCalls ?? []),
            toolCall => toolCall.FunctionCall?.Name == "run_agent_flow");
        var runArgumentsJson = runCall.FunctionCall?.Arguments
            ?? throw new InvalidOperationException("Agent-flow run n-shot did not include tool-call arguments.");
        using var runArguments = JsonDocument.Parse(runArgumentsJson);
        Assert.Equal("example.com", runArguments.RootElement
            .GetProperty("arguments")
            .GetProperty("target")
            .GetString());

        var retryArgumentsJson = addCalls[2].FunctionCall?.Arguments
            ?? throw new InvalidOperationException("Retry-flow n-shot did not include tool-call arguments.");
        using var retryArguments = JsonDocument.Parse(retryArgumentsJson);
        var retryFlowJson = retryArguments.RootElement.GetProperty("json").GetString()
            ?? throw new InvalidOperationException("Retry-flow n-shot did not include flow JSON.");
        using var retryFlow = JsonDocument.Parse(retryFlowJson);
        var retryFlowRoot = retryFlow.RootElement;
        Assert.Equal(2, retryFlowRoot.GetProperty("initState").GetProperty("RetryLimit").GetInt32());

        var branchNode = retryFlowRoot.GetProperty("nodes").EnumerateArray()
            .Single(node => node.GetProperty("type").GetString() == "branch-llm");
        Assert.False(branchNode.TryGetProperty("outputs", out _));
        var branchNames = branchNode.GetProperty("branches").EnumerateObject()
            .Select(branch => branch.Name)
            .OrderBy(name => name)
            .ToArray();
        Assert.Equal(new[] { "fail", "retry", "success" }, branchNames);

        foreach (var addCall in addCalls)
        {
            using var callArguments = JsonDocument.Parse(addCall.FunctionCall!.Arguments!);
            var nShotFlowJson = callArguments.RootElement.GetProperty("json").GetString()
                ?? throw new InvalidOperationException("Agent-flow n-shot did not include flow JSON.");
            using var nShotFlow = JsonDocument.Parse(nShotFlowJson);
            foreach (var node in nShotFlow.RootElement.GetProperty("nodes").EnumerateArray())
            {
                var promptTemplate = node.GetProperty("promptTemplate").GetString() ?? string.Empty;
                if (!node.TryGetProperty("requires", out var requires))
                {
                    continue;
                }

                foreach (var requiredKey in requires.EnumerateArray().Select(value => value.GetString()))
                {
                    Assert.Contains("{{" + requiredKey + "}}", promptTemplate);
                }
            }
        }

        var deletedFlowNames = messages
            .SelectMany(message => message.ToolCalls ?? [])
            .Where(toolCall => toolCall.FunctionCall?.Name == "delete_agent_flow")
            .Select(toolCall => JsonDocument.Parse(toolCall.FunctionCall!.Arguments!).RootElement
                .GetProperty("flow_name").GetString())
            .OrderBy(flowName => flowName)
            .ToArray();
        Assert.Equal(new[] { "quick-scan", "retrying-target-scan", "target-security-recon" }, deletedFlowNames);
    }
}
