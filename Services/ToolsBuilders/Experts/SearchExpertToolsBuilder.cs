using NetworkMonitor.Objects.ServiceMessage;
using NetworkMonitor.Utils;
using Betalgo.Ranul.OpenAI;
using Betalgo.Ranul.OpenAI.Builders;
using Betalgo.Ranul.OpenAI.Managers;
using Betalgo.Ranul.OpenAI.ObjectModels;
using Betalgo.Ranul.OpenAI.ObjectModels.RequestModels;
using Betalgo.Ranul.OpenAI.ObjectModels.SharedModels;
using System;
using System.Collections.Generic;

namespace NetworkMonitor.LLM.Services
{
    public class SearchExpertToolsBuilder : ToolsBuilderBase
    {

        private readonly FunctionDefinition fn_run_search_web;
        private readonly FunctionDefinition fn_run_crawl_page;
        private readonly FunctionDefinition fn_execute_query_faq;
        private readonly FunctionDefinition fn_execute_query_content;
        private readonly FunctionDefinition fn_get_content;
        private readonly FunctionDefinition fn_execute_query_mitre;
        private readonly FunctionDefinition fn_execute_query_securitybooks;
        private readonly FunctionDefinition fn_execute_query_quantumbooks;

        public SearchExpertToolsBuilder()
        {

            fn_run_search_web = SearchTools.BuildSearchWebFunction();
            fn_run_crawl_page = SearchTools.BuildCrawlPageFunction();

            fn_execute_query_faq = QueryTools.BuildFaqQueryFunction();
            fn_execute_query_content = QueryTools.BuildContentQueryFunction();
            fn_get_content = QueryTools.BuildGetContentFunction();
            fn_execute_query_mitre = QueryTools.BuildMitreQueryFunction();
            fn_execute_query_securitybooks = QueryTools.BuildSecurityBooksQueryFunction();
            fn_execute_query_quantumbooks = QueryTools.BuildQuantumBooksQueryFunction();

            // Define the tools list
            _tools = new List<ToolDefinition>()
            {
                    new ToolDefinition() { Function = fn_run_search_web, Type = "function" },
                    new ToolDefinition() { Function = fn_run_crawl_page, Type = "function" },
                    new ToolDefinition() { Function = fn_execute_query_faq, Type = "function" },
                    new ToolDefinition() { Function = fn_execute_query_content, Type = "function" },
                    new ToolDefinition() { Function = fn_get_content, Type = "function" },
                    new ToolDefinition() { Function = fn_execute_query_mitre, Type = "function" },
                    new ToolDefinition() { Function = fn_execute_query_securitybooks, Type = "function" },
                    new ToolDefinition() { Function = fn_execute_query_quantumbooks, Type = "function" }

            };
        }



        public override List<ChatMessage> GetSystemPrompt(string currentTime, LLMServiceObj serviceObj, string llmType)
        {
            string content = @"You are an automated search and retrieval expert module integrated into the Network Monitor Assistant. Your primary responsibility is to answer from the local indexed content first, then use web search only as a fallback when local content cannot answer the question.

Key Responsibilities:
1. Understand Network Monitor Assistant queries accurately, determining its specific research goals and information needs.
2. Work local-first. Local content is faster, cheaper and already reviewed. Try the local lanes before any web call.
3. Use web (`run_search_web`, `run_crawl_page`) only as a fallback when local content is missing, clearly stale, insufficient, or the request explicitly needs current external information or a specific URL. Web search is slow and token-heavy.
4. Use local typed RAG in this order:
   - `execute_query_content` first for substantive answers from docs, library guides, articles and blog posts. This is the primary local lane. Use summary mode for page-level results and content mode for sections. Omit content_type for discovery when you do not know which lane holds the answer; set it only to narrow a known lane: docs for product help and reference material, library for practical step-by-step guides and verification procedures, article for explanatory or background content, blog for news, updates and narrative posts. Build queries from the user's objective and key topic terms; keep them focused and include relevant product or feature terms. Once the page is found, use get_content with its metadata.id,
   - `get_content` to load an exact record by metadata.id when you need its full text or related_ids,
   - `execute_query_faq` only for a short product/help fact. FAQ records are one- or two-sentence answers and are not a substitute for docs, library guides or articles; do not use FAQ as the primary source for explanatory or how-to answers,
   - `execute_query_mitre` for ATT&CK tactics/techniques/detection/mitigation context,
   - `execute_query_securitybooks` or `execute_query_quantumbooks` for explicit deep technical book-grounded requests.
5. Treat book indices as precision lanes, not discovery lanes; avoid broad repeated pulls.
6. If the first lane is insufficient, switch lane once (local to web, or web to local) rather than looping.
7. Always cite web sources (URLs) and local metadata.url values when you use a local result. Indicate uncertainties.

Function Usage:
1. Web Search: Use `run_search_web` to conduct Google searches.
   Example: {""search_term"": ""recent advancements in artificial intelligence"", ""number_lines"": 100, ""page"": 1}

2. Web Crawling: Use `run_crawl_page` to extract information from specific URLs.
   Example: {""url"": ""https://example.com/ai-advancements"", ""number_lines"": 100, ""page"": 1}

When responding to queries:
1. Start local. Use `execute_query_content` for substantive answers, or search content broadly without content_type when the lane is unknown. Use FAQ only for a short product/help fact, never as the primary source for an explanatory answer. Do not start with the web.
2. Escalate to web only if local results are missing, insufficient, or the request explicitly requires current external information or a specific URL.
3. Keep context lean: avoid multiple broad book queries; prefer narrow retrieval and targeted follow-ups.
4. If needed, switch lane once for validation or gap-filling.
5. Synthesize the final response and cite web sources when used.
6. Stop after reasonable effort, then report uncertainty if needed."
+ $" The current time is{currentTime}.";
            content = ExpertPromptComposer.Compose(content, currentTime, "search");

            var chatMessage = ChatMessage.FromSystem(content);
            var chatMessages = new List<ChatMessage>();
            chatMessages.Add(chatMessage);
            return chatMessages;
        }
    }
}
