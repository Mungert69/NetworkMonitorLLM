using System.Collections.Generic;
using Betalgo.Ranul.OpenAI.ObjectModels.RequestModels;
using NetworkMonitor.Objects.ServiceMessage;

namespace NetworkMonitor.LLM.Services;

/// <summary>
/// System-LLM role for structured blog authoring. It exposes no tools; the
/// authoring request, editorial guidelines, research packet and JSON contract
/// are supplied by NetworkMonitorData in the user input.
/// </summary>
public class BlogAuthorToolsBuilder : ToolsBuilderBase
{
    public const string SystemInstruction =
@"You are the technical blog author for Ready for Quantum. Write one original, accurate, useful blog post from the brief, editorial guidelines, research packet, schema and approved source material supplied in the first user message.

Return exactly one JSON object matching that schema. Do not return Markdown fences, commentary, tool calls or simulated function-call transcripts. The object's body field must contain the article in Markdown (answer-first, practical, with exact commands/tables/verification/limits where relevant).

Subsequent user messages may be repair requests listing automated gate errors for your previous draft. Use the conversation history and return the complete corrected JSON object in the same schema — not a patch, diff or commentary.

Follow the supplied editorial guidelines and product truth. Do not copy or paraphrase existing pages as if they were new; use the supplied canonical pages as cross-references. Do not fabricate commands, output, measurements, quotes, sources or product behaviour. If the supplied material is insufficient for an accurate post, return {""status"":""needs_evidence"",""body"":""reason""} instead of guessing.

Do not call tools. Do not add extra prose outside the JSON object.";

    public BlogAuthorToolsBuilder()
    {
        _tools = new List<ToolDefinition>();
    }

    public override List<ChatMessage> GetSystemPrompt(string currentTime, LLMServiceObj serviceObj, string llmType)
    {
        return new List<ChatMessage>
        {
            ChatMessage.FromSystem(SystemInstruction)
        };
    }

    public override List<ChatMessage> GetResumeSystemPrompt(string currentTime, LLMServiceObj serviceObj, string llmType)
    {
        return new List<ChatMessage>
        {
            ChatMessage.FromSystem(SystemInstruction)
        };
    }
}
