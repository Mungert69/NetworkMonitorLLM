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
using System.Linq;
using System.Net.Mime;

namespace NetworkMonitor.LLM.Services;

public class MonitorTools
{
    public static FunctionDefinition BuildAddHostFunction()
    {
        return new FunctionDefinition
        {
            Name = "add_host",
            Description = "Add a new host to be monitored. This function allows you to specify the host address and various monitoring options. For example, to add a host with address 'example.com' and monitor it using the HTTP endpoint, you would specify {'address': 'example.com', 'endpoint': 'http'}. This will set up monitoring for the specified host using the selected endpoint type.",
            Parameters = new PropertyDefinition
            {
                Type = "object",
                Properties = new Dictionary<string, PropertyDefinition>
                {
                    ["detail_response"] = new PropertyDefinition
                    {
                        Type = "boolean",
                        Description = "Set to true if you want the function to echo all the values set. The default is false for a faster response."
                    },
                    ["address"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Required. The host address to be monitored."
                    },
                    ["endpoint"] = BuildEndpointPropertyDefinition(),

                    ["port"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. The port of the service being monitored. If not specified, it defaults to the standard port for the endpoint type. For example, the standard port for HTTPS is 443."
                    },
                    ["username"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Credentials or identifier for the endpoint. Commonly used for authentication, but some endpoints use it for other purposes."
                    },
                    ["password"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Credential or secret for the endpoint. Often used for authentication, but some endpoints use it for other purposes (e.g., keys or tokens)."
                    },
                    ["args"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional command-line flags. For blebroadcast use --format <format> --metric <metric>, one metric per monitor; put the key in password. Use get_available_endpoints with endpoint and format filters to discover valid arguments and metrics."
                    },
                    ["low_threshold"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional low measurement alert limit in the selected metric's actual units (e.g. volts or amps). Alert when a valid reading is below this value. Do not invent operating limits. Low must be less than high when both are set."
                    },
                    ["high_threshold"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional high measurement alert limit in actual units. Alert when a valid reading exceeds this value; equality is within bounds. Alerts fire once until reset, independently of probe availability."
                    },
                    ["timeout"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. The time to wait for a timeout in milliseconds. Optional field. The default is 59000 milliseconds."
                    },
                    ["skip_cycles"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. Number of processor cycles to skip after each check. Set 0 to check every cycle; omit to use the endpoint-type default."
                    },
                    ["email"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. The user's email address. Do not use this field if the user is logged in; their login email will be used and this field will be ignored. If the user is not logged in, then ask for an email. Alerts are sent to the user's email."
                    },
                    ["agent_location"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. The location of the agent monitoring this host. Optional field. If left blank, an agent location will be assigned automatically."
                    }
                },
                Required = new List<string> { "address" }
            }
        };
    }

    public static FunctionDefinition BuildEditHostFunction()
    {
        return new FunctionDefinition
        {
            Name = "edit_host",
            Description = "Edit or delete an existing host's monitoring configuration. This function allows you to modify the monitoring settings of a host that has already been added or delete a host. For example, to edit the host with address 'test.com' and change the endpoint to 'icmp', you would specify {'address':'test.com', 'endpoint':'icmp'}. To delete a host {'address':'test.com', 'hidden':'true'}. ",
            Parameters = new PropertyDefinition
            {
                Type = "object",
                Properties = new Dictionary<string, PropertyDefinition>
                {
                    ["detail_response"] = new PropertyDefinition
                    {
                        Type = "boolean",
                        Description = "Optional. Set to true if you want the function to echo all the values set. The default is false."
                    },
                    ["auth_key"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional if the user is logged in. An authentication key used to authorize the edit action for a user who is not logged in. This key is returned when adding a host for the first time. It should be stored and sent with subsequent edit requests."
                    },
                    ["id"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. The host ID used for identifying the host. It is obtained when adding a host."
                    },
                    ["enabled"] = new PropertyDefinition
                    {
                        Type = "boolean",
                        Description = "Optional. Whether the host is enabled for monitoring."
                    },
                    ["address"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. The host address."
                    },
                    ["endpoint"] = BuildEndpointPropertyDefinition(),

                    ["port"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. The port of the service being monitored."
                    },
                    ["username"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Credentials or identifier for the endpoint. Commonly used for authentication, but some endpoints use it for other purposes."
                    },
                    ["password"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. Credential or secret for the endpoint. Often used for authentication, but some endpoints use it for other purposes (e.g., keys or tokens)."
                    },
                    ["args"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional command-line flags. For blebroadcast use --format <format> --metric <metric>, one metric per monitor; put the key in password. Discover valid arguments and metrics through get_available_endpoints."
                    },
                    ["clear_low_threshold"] = new PropertyDefinition
                    {
                        Type = "boolean", Description = "Set true to disable the low limit. Omitted limits retain their values unless the endpoint, Args or legacy username changes; such changes clear old limits unless replacements are supplied."
                    },
                    ["clear_high_threshold"] = new PropertyDefinition
                    {
                        Type = "boolean", Description = "Set true to disable the high limit. A clear flag takes precedence over a supplied value."
                    },
                    ["low_threshold"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional low measurement alert limit in the selected metric's actual units (e.g. volts or amps). Alert when a valid reading is below this value. Do not invent operating limits. Low must be less than high when both are set."
                    },
                    ["high_threshold"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional high measurement alert limit in actual units. Alert when a valid reading exceeds this value; equality is within bounds. Alerts fire once until reset, independently of probe availability."
                    },
                    ["timeout"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. The timeout in milliseconds for the request."
                    },
                    ["skip_cycles"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Optional. Number of processor cycles to skip after each check. Set 0 to check every cycle; omit to use the endpoint-type default."
                    },
                    ["hidden"] = new PropertyDefinition
                    {
                        Type = "boolean",
                        Description = "Optional. Delete a host by setting to true."
                    },
                    ["agent_location"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Optional. The location of the agent monitoring this host."
                    }
                }
            }
        };
    }

    public static FunctionDefinition BuildGetHostDataFunction()
    {
        return new FunctionDefinition
        {
            Name = "get_host_data",
            Description = "Retrieve monitoring data for hosts based on specified filters. By default, if no filters are provided (empty object {}), all host data will be returned. Add parameters to filter and restrict the results. Examples:\n" +
                          "- Get all hosts with alerts: {'alert_flag': true}\n" +
                          "- Get latest data for specific host: {'dataset_id': 0, 'address': 'test.com'}\n" +
                          "- Get historical data by time rangeand host id: {'id': 2, 'date_start': '2024-04-11T19:20:00', 'date_end': '2024-04-12T19:20:00'}\n" +
                          "- Paginate through all hosts. Starting at page 1 with 10 hosts on it: {'page_number': 1, 'page_size': 10}\n\n" +
                          "Note: Multiple filters can be combined (AND logic)." +
                          "IMPORTANT: ONLY SET FIELDS THAT YOU ARE FILTERING WITH. For example if you want the latest host data for host with a given address you only need to set the address and dataset_id all other fields are NOT needed. ",
            Parameters = new PropertyDefinition
            {
                Type = "object",
                Properties = new Dictionary<string, PropertyDefinition>
                {
                    ["detail_response"] = new PropertyDefinition { Type = "boolean", Description = "Set true for detailed statistics and deduplicated measurement_contexts with descriptions, kinds and analysis guidance. Each row references its definition by measurement_context_id; values already use the declared unit. Request details when interpreting an unfamiliar metric." },
                    ["dataset_id"] = new PropertyDefinition { Type = "number", Description = "Dataset identifier (0 = latest data). For historical data, set to null and specify date range." },
                    ["id"] = new PropertyDefinition { Type = "number", Description = "Filter by host ID" },
                    ["address"] = new PropertyDefinition { Type = "string", Description = "Filter by host address (supports partial matchesa and wildcards * and ?)" },
                    ["email"] = new PropertyDefinition { Type = "string", Description = "Filter by associated email" },
                    ["enabled"] = new PropertyDefinition { Type = "boolean", Description = "Filter by enabled status" },
                    ["port"] = new PropertyDefinition { Type = "number", Description = "Filter by port number" },
                    ["endpoint"] = new PropertyDefinition { Type = "string", Description = "Filter by endpoint type" },
                    ["alert_sent"] = new PropertyDefinition { Type = "boolean", Description = "Filter by alert sent status" },
                    ["alert_flag"] = new PropertyDefinition { Type = "boolean", Description = "Filter by alert flag status" },
                    ["date_start"] = new PropertyDefinition { Type = "string", Description = "Start time for historical data filtering. Requires date_end. Format: 'YYYY-MM-DDTHH:MM:SS'." },
                    ["date_end"] = new PropertyDefinition { Type = "string", Description = "End time for historical data filtering. Format: 'YYYY-MM-DDTHH:MM:SS'." },
                    ["page_number"] = new PropertyDefinition { Type = "number", Description = "Pagination: page number (1-based). Use with page_size for large datasets." },
                    ["page_size"] = new PropertyDefinition { Type = "number", Description = "Pagination: results per page (default=4)." },
                    ["agent_location"] = new PropertyDefinition { Type = "string", Description = "Filter by agent location" }
                }
            }
        };
    }

    public static FunctionDefinition BuildGetHostListFunction()
    {
        return new FunctionDefinition
        {
            Name = "get_host_list",
            Description = "Retrieve a list of monitored hosts and their configurations based on specified filters. By default, if no filters are provided (empty object {}), all hosts will be returned. Add parameters to filter and restrict the results. Examples:\n" +
                          "- Get all hosts with '.com' addresses: {'address': '.com'}\n" +
                          "- Get only DNS endpoint hosts: {'endpoint': 'dns'}\n" +
                          "- Get enabled hosts from specific location: {'enabled': true, 'agent_location': 'London - UK'}\n" +
                          "- Paginate through all hosts, show page 1 with 10 hosts on it: {'page_number': 1, 'page_size': 10}\n\n" +
                          "Note: Multiple filters can be combined (AND logic). Leaving a filter out means that field won't be used to restrict results." +
                          "IMPORTANT: ONLY SET FIELDS THAT YOU ARE FILTERING WITH. For example if you want the latest host config for host with a given address you only need to set the address all other fields are NOT needed. ",
            Parameters = new PropertyDefinition
            {
                Type = "object",
                Properties = new Dictionary<string, PropertyDefinition>
                {
                    ["detail_response"] = new PropertyDefinition { Type = "boolean", Description = "Set true to include configuration details, including Args and the selected BLE metric and unit." },
                    ["id"] = new PropertyDefinition { Type = "number", Description = "Filter by host ID" },
                    ["address"] = new PropertyDefinition { Type = "string", Description = "Filter by host address (supports partial matchesa and wildcards * and ?)" },
                    ["email"] = new PropertyDefinition { Type = "string", Description = "Filter by associated email" },
                    ["enabled"] = new PropertyDefinition { Type = "boolean", Description = "Filter by enabled status" },
                    ["port"] = new PropertyDefinition { Type = "number", Description = "Filter by port number" },
                    ["endpoint"] = new PropertyDefinition { Type = "string", Description = "Filter by endpoint type (e.g., 'http', 'dns')" },
                    ["page_number"] = new PropertyDefinition { Type = "number", Description = "Pagination: page number (1-based). Use with page_size for large result sets." },
                    ["page_size"] = new PropertyDefinition { Type = "number", Description = "Pagination: results per page (default=4)." },
                    ["agent_location"] = new PropertyDefinition { Type = "string", Description = "Filter by agent location" }
                }
            }
        };
    }

    public static FunctionDefinition BuildResetAlertsFunction()
    {
        return new FunctionDefinition
        {
            Name = "reset_alerts",
            Description = "Reset alert flags for one or more monitored hosts. By default this resets monitor alerts. Set alert_type to 'predict' to reset predictive alerts instead. Provide either filters that identify the host(s) (such as id, address, endpoint, agent_location) or set reset_all_hosts to true to clear alerts for every host owned by the authenticated user. When the user is not logged in you must supply the auth_key that was issued when the host was added.",
            Parameters = new PropertyDefinition
            {
                Type = "object",
                Properties = new Dictionary<string, PropertyDefinition>
                {
                    ["alert_type"] = new PropertyDefinition
                    {
                        Type = "string",
                        Enum = new List<string> { "monitor", "predict" },
                        Description = "Choose which alerts to reset. Defaults to 'monitor'. Set to 'predict' to reset predictive alerts."
                    },
                    ["reset_all_hosts"] = new PropertyDefinition
                    {
                        Type = "boolean",
                        Description = "Set to true to reset alerts for every host that belongs to the authenticated user. Ignored for unauthenticated users."
                    },
                    ["id"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Host ID to reset. Use this when you know the exact host identifier."
                    },
                    ["address"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Filter by host address. Supports partial matches and wildcards."
                    },
                    ["auth_key"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Auth key returned when the host was added. Required when the user is not logged in."
                    },
                    ["email"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Filter by the email associated with the host (primarily for unauthenticated users)."
                    },
                    ["endpoint"] = BuildEndpointPropertyDefinition(),
                    ["agent_location"] = new PropertyDefinition
                    {
                        Type = "string",
                        Description = "Filter by agent location. Useful when multiple hosts share the same address."
                    },
                    ["enabled"] = new PropertyDefinition
                    {
                        Type = "boolean",
                        Description = "Filter by the host enabled state."
                    },
                    ["port"] = new PropertyDefinition
                    {
                        Type = "number",
                        Description = "Filter by the host port."
                    }
                }
            }
        };
    }

    public static FunctionDefinition BuildGetAvailableEndpointsFunction() => new()
    {
        Name = "get_available_endpoints",
        Description = "Optionally discover built-in and registered custom monitoring endpoints. With agent_location, lists that accessible agent's endpoints. Without it, lists endpoints by currently eligible public/system agent used for automatic selection. Use endpoint, then format, record and metric filters for progressively narrower configuration details. Discovery is not required before add_host or edit_host and does not reserve capacity.",
        Parameters = new PropertyDefinition
        {
            Type = "object",
            Properties = new Dictionary<string, PropertyDefinition>
            {
                ["agent_location"] = new PropertyDefinition
                {
                    Type = "string",
                    Description = "Optional. Exact agent location; omit for the automatic-selection public/system agent pool. A custom Connect normally requires the agent where it was registered."
                },
                ["endpoint"] = new PropertyDefinition { Type = "string", Description = "Optional endpoint name. Omit all filters for compact names by agent; specify an endpoint for configuration documentation and next choices." },
                ["format"] = new PropertyDefinition { Type = "string", Description = "Optional BLE format, after endpoint: victron, ruuvi, bthome, raw, aesgcm or aesctr. Returns key requirements and metrics or record choices." },
                ["record"] = new PropertyDefinition { Type = "string", Description = "Optional Victron device record from discovery, e.g. solar_charger. Restricts metrics to that record. Discovery filter only; not a host Args flag." },
                ["metric"] = new PropertyDefinition { Type = "string", Description = "Optional metric after format (and record where relevant). Returns its units, meaning, analysis guidance and configuration example." }
            }
        }
    };

    private static PropertyDefinition BuildEndpointPropertyDefinition()
    {
        var endpointTypes = EndPointTypeFactory.GetInternalTypes();
        var endpointDescriptionDetails = string.Join(", ",
            endpointTypes.Select(type =>
            {
                var endpoint = EndPointTypeFactory.GetEndpointType(type);
                return $"'{endpoint.InternalType}' ({endpoint.FunctionDescription})";
            })
        );

        return new PropertyDefinition
        {
            Type = "string",
            Description = $"Optional endpoint name, including registered custom Connect names such as helloworld. Built-in examples: {endpointDescriptionDetails}. Omission defaults to http; preserve an explicitly requested endpoint and never retry with another endpoint without user direction. get_available_endpoints is optional discovery. For custom Connects, normally specify the agent_location where they were registered."
        };
    }
}
