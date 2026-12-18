using NetworkMonitor.Objects.ServiceMessage;
using NetworkMonitor.Utils;
using NetworkMonitor.Objects;
using NetworkMonitor.Objects.Factory;
using Betalgo.Ranul.OpenAI;
using Betalgo.Ranul.OpenAI.Builders;
using Betalgo.Ranul.OpenAI.Managers;
using Betalgo.Ranul.OpenAI.ObjectModels;
using Betalgo.Ranul.OpenAI.ObjectModels.RequestModels;
using Betalgo.Ranul.OpenAI.ObjectModels.SharedModels;
using System;
using System.Collections.Generic;
using System.Net.Mime;

namespace NetworkMonitor.LLM.Services;

public static class QueryTools
{
    private static readonly List<string> VectorSearchModes = new() { "content", "question", "summary" };

    private static PropertyDefinition BuildVectorSearchModeProperty(string description)
    {
        return new PropertyDefinition
        {
            Type = "string",
            Enum = VectorSearchModes,
            Description = description
        };
    }

    public static FunctionDefinition BuildQueryFunction()
    {
        const string description = @"
Generic local RAG search across any index.
This function does not use the public internet.

Use this when the caller must choose the index dynamically.
Inputs:
  - query_text: search text for initial semantic lookup.
  - index_name: target index (for example content, mitre, securitybooks, quantumbooks).
  - vector_search_mode: embedding lane to search: content, question, or summary.
  - content_type / record_type: optional content-index filters (blog, docs, library, article, faq / item, chunk, faq).

Follow-up retrieval is supported with locator/filter parameters.
For pure follow-up calls, query_text may be empty if anchor/filter parameters are provided.
";

        return new FunctionDefinition
        {
            Name = "execute_query",
            Description = description,
            Parameters = new PropertyDefinition
            {
                Type = "object",
                Properties = new Dictionary<string, PropertyDefinition>
                {
                    ["query_text"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "The search query or question. This will be embedded and used for the vector search against the selected embedding field."
                    },
                    ["index_name"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "The name of the index to search. This determines which knowledge base or document set is queried. " +
                                      "Examples: Use 'content' to search site FAQs, docs, library, articles and blog posts, 'securitybooks' for security related information, 'quantumbooks' for quantum ready and safety related information or 'mitre' to search the MITRE ATT&CK document set."
                    },
                    ["content_type"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. For the content index, restrict results to one content type: blog, docs, library, article or faq."
                    },
                    ["record_type"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. For the content index, restrict results to item (page), chunk (section) or faq records."
                    },
                    ["vector_search_mode"] = BuildVectorSearchModeProperty(
                        "Embedding lane to search: content, question, or summary."),
                    ["user_id"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. For memory-style indices (for example llm_history_turns), filter results to this user id."
                    },
                    ["session_id"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. For memory-style indices, filter results to a single session id."
                    },
                    ["top_k"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. Number of results to return. Defaults to backend default."
                    },
                    ["include_tool_turns"] = new PropertyDefinition
                    {
                        Type = "boolean",
                        Description = "Optional. For memory-style indices, include tool-call and tool-response turns. Defaults to false."
                    },
                    ["include_metadata"] = new PropertyDefinition
                    {
                        Type = "boolean",
                        Description = "Optional. Return metadata and actionable locator fields in query_result_v2 payload."
                    },
                    ["anchor_doc_id"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Anchor follow-up retrieval to a specific document id."
                    },
                    ["anchor_chunk_id"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Anchor follow-up retrieval to a specific chunk id."
                    },
                    ["neighbor_window"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. Neighbor chunk window around the anchor chunk."
                    },
                    ["filter_doc_id"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Restrict retrieval to a specific doc_id."
                    },
                    ["filter_chunk_id"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Restrict retrieval to a specific chunk_id."
                    },
                    ["filter_source_file"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Restrict retrieval to a source_file."
                    },
                    ["filter_section_path"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Restrict retrieval to section_path."
                    },
                    ["filter_page_start"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. Restrict retrieval to chunks overlapping pages >= this value."
                    },
                    ["filter_page_end"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. Restrict retrieval to chunks overlapping pages <= this value."
                    },
                    ["filter_chunk_index_min"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. Restrict retrieval to chunk_index >= this value."
                    },
                    ["filter_chunk_index_max"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. Restrict retrieval to chunk_index <= this value."
                    }
                },
                Required = new List<string> { "query_text", "index_name", "vector_search_mode" }
            }
        };
    }

    public static FunctionDefinition BuildFaqQueryFunction()
    {
        return new FunctionDefinition
        {
            Name = "execute_query_faq",
            Description = @"
Search the local FAQ/help content (content index, question lane).
FAQ records are short one- or two-sentence answers. Use this for a quick product/help fact, not for detailed guidance.
For explanatory or how-to answers, prefer execute_query_content over docs, library guides, articles and blog posts.
Results include metadata.title and metadata.url. Cite the URL when you use the answer.
This function does not use the public internet.
",
            Parameters = new PropertyDefinition
            {
                Type = "object",
                Properties = new Dictionary<string, PropertyDefinition>
                {
                    ["query_text"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Natural-language query for FAQ/help content."
                    },
                    ["vector_search_mode"] = BuildVectorSearchModeProperty(
                        "Accepted for compatibility. The FAQ lane uses the question embedding."),
                    ["top_k"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional number of results to return."
                    }
                },
                Required = new List<string> { "query_text", "vector_search_mode" }
            }
        };
    }

    public static FunctionDefinition BuildContentQueryFunction()
    {
        return new FunctionDefinition
        {
            Name = "execute_query_content",
            Description = @"
Search the local site content index (content) for docs, library guides, articles and blog posts.
This is the primary local lane for substantive answers.
Build queries from the user's objective and key topic terms; keep them focused and include relevant product or feature terms.
Use summary mode for page-level results and content mode for section-level detail.
Omit content_type for discovery when you do not know which lane holds the answer.
Set content_type only to narrow a known lane: docs for product help and reference material; library for practical step-by-step guides and verification procedures; article for explanatory or background content; blog for news, updates and narrative posts.
Results include metadata.title, metadata.url, metadata.type and metadata.related_ids. Cite the URL when you use the content.
This function does not use the public internet.
",
            Parameters = new PropertyDefinition
            {
                Type = "object",
                Properties = new Dictionary<string, PropertyDefinition>
                {
                    ["query_text"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Natural-language query for site documentation, library guides, articles or blog content."
                    },
                    ["vector_search_mode"] = BuildVectorSearchModeProperty(
                        "summary for page-level results; content for section-level detail."),
                    ["content_type"] = new PropertyDefinition
                    {
                        Type = "string",
                        Enum = new List<string> { "blog", "docs", "library", "article" },
                        Description = "Optional. Omit for discovery across all content lanes. Set to narrow a known lane: docs for product help and reference material; library for practical step-by-step guides and verification procedures; article for explanatory or background content; blog for news, updates and narrative posts."
                    },
                    ["top_k"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional number of results to return."
                    }
                },
                Required = new List<string> { "query_text", "vector_search_mode" }
            }
        };
    }

    public static FunctionDefinition BuildGetContentFunction()
    {
        return new FunctionDefinition
        {
            Name = "get_content",
            Description = @"
Load a specific site content record from the content index by id.
Use the id from metadata.id or metadata.doc_id in a prior content or FAQ result.
Returns the title, URL, summary/body and related_ids. Cite metadata.url.
This function does not use the public internet.
",
            Parameters = new PropertyDefinition
            {
                Type = "object",
                Properties = new Dictionary<string, PropertyDefinition>
                {
                    ["filter_doc_id"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Required. The content id from metadata.id or metadata.doc_id."
                    },
                    ["top_k"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional number of records to return. Defaults to 1."
                    }
                },
                Required = new List<string> { "filter_doc_id" }
            }
        };
    }

    public static FunctionDefinition BuildMitreQueryFunction()
    {
        return new FunctionDefinition
        {
            Name = "execute_query_mitre",
            Description = @"
Search the local MITRE ATT&CK index only (mitre).
Use this for tactic/technique context, detection ideas, and mitigation references.
This function does not use the public internet.
",
            Parameters = new PropertyDefinition
            {
                Type = "object",
                Properties = new Dictionary<string, PropertyDefinition>
                {
                    ["query_text"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Natural-language query for MITRE ATT&CK content."
                    },
                    ["vector_search_mode"] = BuildVectorSearchModeProperty(
                        "Embedding lane to search: content, question, or summary. Use content unless you have a specific reason."),
                    ["top_k"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional number of results to return."
                    }
                },
                Required = new List<string> { "query_text", "vector_search_mode" }
            }
        };
    }

    public static FunctionDefinition BuildSecurityBooksQueryFunction()
    {
        return new FunctionDefinition
        {
            Name = "execute_query_securitybooks",
            Description = @"
Search the local Security Books index only (securitybooks).
Use this for deep technical guidance. This lane supports chunk/doc metadata when available.
For follow-up retrieval, use anchor_doc_id/anchor_chunk_id/neighbor_window or filter_* fields from prior query_result_v2 actionable metadata.
This function does not use the public internet.
For pure follow-up calls, query_text may be empty if anchor/filter parameters are provided.
",
            Parameters = new PropertyDefinition
            {
                Type = "object",
                Properties = new Dictionary<string, PropertyDefinition>
                {
                    ["query_text"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Initial search text for security book content. For follow-up locator/filter calls, this can be empty."
                    },
                    ["vector_search_mode"] = BuildVectorSearchModeProperty(
                        "Embedding lane to search: content, question, or summary. Use content unless you have a specific reason."),
                    ["top_k"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional number of results to return."
                    },
                    ["include_metadata"] = new PropertyDefinition
                    {
                        Type = "boolean",
                        Description = "Optional. Return locator metadata when available. Default true for this function."
                    },
                    ["anchor_doc_id"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Anchor follow-up retrieval to a specific doc id."
                    },
                    ["anchor_chunk_id"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Anchor follow-up retrieval to a specific chunk id."
                    },
                    ["neighbor_window"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. Number of neighboring chunks to fetch around the anchor."
                    },
                    ["filter_doc_id"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Restrict retrieval to a specific doc_id."
                    },
                    ["filter_chunk_id"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Restrict retrieval to a specific chunk_id."
                    },
                    ["filter_source_file"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Restrict retrieval to a source_file."
                    },
                    ["filter_section_path"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Restrict retrieval to section_path."
                    },
                    ["filter_page_start"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. Restrict retrieval to chunks overlapping pages >= this value."
                    },
                    ["filter_page_end"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. Restrict retrieval to chunks overlapping pages <= this value."
                    },
                    ["filter_chunk_index_min"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. Restrict retrieval to chunk_index >= this value."
                    },
                    ["filter_chunk_index_max"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. Restrict retrieval to chunk_index <= this value."
                    }
                },
                Required = new List<string> { "query_text", "vector_search_mode" }
            }
        };
    }

    public static FunctionDefinition BuildQuantumBooksQueryFunction()
    {
        return new FunctionDefinition
        {
            Name = "execute_query_quantumbooks",
            Description = @"
Search the local Quantum Books index only (quantumbooks).
Use this for deep technical quantum-readiness guidance. This lane supports chunk/doc metadata when available.
For follow-up retrieval, use anchor_doc_id/anchor_chunk_id/neighbor_window or filter_* fields from prior query_result_v2 actionable metadata.
This function does not use the public internet.
For pure follow-up calls, query_text may be empty if anchor/filter parameters are provided.
",
            Parameters = new PropertyDefinition
            {
                Type = "object",
                Properties = new Dictionary<string, PropertyDefinition>
                {
                    ["query_text"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Initial search text for quantum book content. For follow-up locator/filter calls, this can be empty."
                    },
                    ["vector_search_mode"] = BuildVectorSearchModeProperty(
                        "Embedding lane to search: content, question, or summary. Use content unless you have a specific reason."),
                    ["top_k"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional number of results to return."
                    },
                    ["include_metadata"] = new PropertyDefinition
                    {
                        Type = "boolean",
                        Description = "Optional. Return locator metadata when available. Default true for this function."
                    },
                    ["anchor_doc_id"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Anchor follow-up retrieval to a specific doc id."
                    },
                    ["anchor_chunk_id"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Anchor follow-up retrieval to a specific chunk id."
                    },
                    ["neighbor_window"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. Number of neighboring chunks to fetch around the anchor."
                    },
                    ["filter_doc_id"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Restrict retrieval to a specific doc_id."
                    },
                    ["filter_chunk_id"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Restrict retrieval to a specific chunk_id."
                    },
                    ["filter_source_file"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Restrict retrieval to a source_file."
                    },
                    ["filter_section_path"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Restrict retrieval to section_path."
                    },
                    ["filter_page_start"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. Restrict retrieval to chunks overlapping pages >= this value."
                    },
                    ["filter_page_end"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. Restrict retrieval to chunks overlapping pages <= this value."
                    },
                    ["filter_chunk_index_min"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. Restrict retrieval to chunk_index >= this value."
                    },
                    ["filter_chunk_index_max"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. Restrict retrieval to chunk_index <= this value."
                    }
                },
                Required = new List<string> { "query_text", "vector_search_mode" }
            }
        };
    }
}
