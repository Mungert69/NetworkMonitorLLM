using RabbitMQ.Client;
using RabbitMQ.Client.Events;
using NetworkMonitor.Objects.ServiceMessage;
using NetworkMonitor.Objects;
using NetworkMonitor.LLM.Services;
using NetworkMonitor.LLM.Services.ImageGeneration;
using NetworkMonitor.Coordinator;
using System.Collections.Generic;
using System;
using System.Text;
using System.Diagnostics;
using System.Linq;
using System.Threading.Tasks;
using NetworkMonitor.Utils;
using Microsoft.Extensions.Logging;
using NetworkMonitor.Objects.Factory;
using NetworkMonitor.Utils.Helpers;
using NetworkMonitor.Objects.Repository;
using System.Net;
using Microsoft.EntityFrameworkCore.Diagnostics;
namespace NetworkMonitor.LLM.Services;

public interface IRabbitListener
{

    Task<ResultObj> StartSession(LLMServiceObj? llmServiceObj);
    Task<ResultObj> UserInput(LLMServiceObj? llmServiceObj);
    Task Shutdown();
    Task<ResultObj> Setup();



}

public class RabbitListener : RabbitListenerBase, IRabbitListener
{
    protected ILLMService _llmService;
    private string _serviceID = "monitor";
    private readonly IQueryCoordinator _queryCoordinator;
    protected readonly IFunctionDefinitionRegistry _registryCache;
    private readonly string _exchangeType;
    private readonly string _routingKey;

    private readonly ILlmMessageHmacService? _llmMessageHmacService;
    private readonly IRabbitRepo? _rabbitRepo;
    private readonly IImageGenerationService? _imageGenerationService;
    public RabbitListener(ILLMService llmService, ILogger<RabbitListenerBase> logger, SystemParams systemParams, IQueryCoordinator queryCoordinator, IFunctionDefinitionRegistry registryCache, ILlmMessageHmacService? llmMessageHmacService = null, IRabbitConnectionPool? connectionPool = null, IRabbitRepo? rabbitRepo = null, IImageGenerationService? imageGenerationService = null) : base(logger, DeriveSystemUrl(systemParams), connectionPool: connectionPool)
    {

        _llmService = llmService;
        _serviceID = systemParams.ServiceID ?? "monitor";
        _exchangeType = systemParams.RabbitExchangeType;
        _routingKey = systemParams.RabbitRoutingKey;
        _queryCoordinator = queryCoordinator;
        _registryCache = registryCache;
        _llmMessageHmacService = llmMessageHmacService;
        _rabbitRepo = rabbitRepo;
        _imageGenerationService = imageGenerationService;

    }

    private static SystemUrl DeriveSystemUrl(SystemParams systemParams)
    {
        return systemParams.ThisSystemUrl;
    }
    protected override void InitRabbitMQObjs()
    {




        _rabbitMQObjs.Add(new RabbitMQObj()
        {
            ExchangeName = "llmStartSession" + _serviceID,
            FuncName = "llmStartSession",
            MessageTimeout = 600000,
            Type = _exchangeType,
            RoutingKeys = new List<string> { _routingKey }
        });
        _rabbitMQObjs.Add(new RabbitMQObj()
        {
            ExchangeName = "llmUserInput" + _serviceID,
            FuncName = "llmUserInput",
            MessageTimeout = 600000,
            Type = _exchangeType,
            RoutingKeys = new List<string> { _routingKey }
        });
        _rabbitMQObjs.Add(new RabbitMQObj()
        {
            ExchangeName = "llmRemoveSession" + _serviceID,
            FuncName = "llmRemoveSession",
            MessageTimeout = 60000,
            Type = _exchangeType,
            RoutingKeys = new List<string> { _routingKey }
        });
        _rabbitMQObjs.Add(new RabbitMQObj()
        {
            ExchangeName = "llmStopRequest" + _serviceID,
            FuncName = "llmStopRequest",
            MessageTimeout = 60000,
            Type = _exchangeType,
            RoutingKeys = new List<string> { _routingKey }
        });
        _rabbitMQObjs.Add(new RabbitMQObj()
        {
            ExchangeName = "queryIndexResult" + _serviceID,
            FuncName = "queryIndexResult",
            MessageTimeout = 60000,
            Type = _exchangeType,
            RoutingKeys = new List<string> { _routingKey }
        });
        _rabbitMQObjs.Add(new RabbitMQObj()
        {
            ExchangeName = "getFunctionRegistry" + _serviceID,
            FuncName = "getFunctionRegistry",
            MessageTimeout = 60000,
            Type = _exchangeType,
            RoutingKeys = new List<string> { _routingKey }
        });
        _rabbitMQObjs.Add(new RabbitMQObj()
        {
            ExchangeName = "getFunctionRegistryFiltered" + _serviceID,
            FuncName = "getFunctionRegistryFiltered",
            MessageTimeout = 60000,
            Type = _exchangeType,
            RoutingKeys = new List<string> { _routingKey }
        });
        if (_imageGenerationService?.IsConfigured == true)
        {
            _rabbitMQObjs.Add(new RabbitMQObj()
            {
                ExchangeName = "oa.imagegen.generate" + _serviceID,
                FuncName = "imageGeneration",
                MessageTimeout = 300000,
                Type = ExchangeType.Direct
            });
        }

    }
    protected override async Task<ResultObj> DeclareConsumers()
    {
        var result = new ResultObj();
        result.Success = true;
        try
        {
            await Parallel.ForEachAsync(_rabbitMQObjs, async (rabbitMQObj, cancellationToken) =>
              {

                  if (rabbitMQObj.ConnectChannel != null)
                  {

                      rabbitMQObj.Consumer = new AsyncEventingBasicConsumer(rabbitMQObj.ConnectChannel);
                      await rabbitMQObj.ConnectChannel.BasicConsumeAsync(
                              queue: rabbitMQObj.QueueName,
                              autoAck: false,
                              consumer: rabbitMQObj.Consumer
                          );


                      switch (rabbitMQObj.FuncName)
                      {
                          case "llmStartSession":
                              await RegisterConsumerHandlerAsync(rabbitMQObj, 1, "llmStartSession", (model, ea) =>
                              {
                                  _ = StartSession(ConvertToObject<LLMServiceObj>(model, ea));
                                  return Task.CompletedTask;
                              });
                              break;
                          case "llmStopRequest":
                              await RegisterConsumerHandlerAsync(rabbitMQObj, 1, "llmStopRequest", (model, ea) =>
                              {
                                  _ = StopRequest(ConvertToObject<LLMServiceObj>(model, ea));
                                  return Task.CompletedTask;
                              });
                              break;
                          case "llmRemoveSession":
                              await RegisterConsumerHandlerAsync(rabbitMQObj, 1, "llmRemoveSession", (model, ea) =>
                              {
                                  _ = RemoveSession(ConvertToObject<LLMServiceObj>(model, ea));
                                  return Task.CompletedTask;
                              });
                              break;
                          case "llmUserInput":
                              await RegisterConsumerHandlerAsync(rabbitMQObj, 1, "llmUserInput", (model, ea) =>
                              {
                                  _ = UserInput(ConvertToObject<LLMServiceObj>(model, ea));
                                  return Task.CompletedTask;
                              });
                              break;
                          case "queryIndexResult":
                              await RegisterConsumerHandlerAsync(rabbitMQObj, 1, "queryIndexResult", async (model, ea) =>
                              {
                                  await QueryIndexResult(ConvertToObject<QueryIndexRequest>(model, ea));
                              });
                              break;
                          case "getFunctionRegistry":
                              await RegisterConsumerHandlerAsync(rabbitMQObj, 1, "getFunctionRegistry", async (model, ea) =>
                              {
                                  await GetFunctionRegistryAsync(ConvertToObject<BackendControlCommand>(model, ea), false);
                              });
                              break;
                          case "getFunctionRegistryFiltered":
                              await RegisterConsumerHandlerAsync(rabbitMQObj, 1, "getFilteredFunctionRegistry", async (model, ea) =>
                              {
                                  await GetFunctionRegistryAsync(ConvertToObject<BackendControlCommand>(model, ea), true);
                              });
                              break;
                          case "imageGeneration":
                              await RegisterConsumerHandlerAsync(rabbitMQObj, 1, "imageGeneration", async (model, ea) =>
                              {
                                  await ImageGeneration(ConvertToObject<ImageGenerationRequest>(model, ea));
                              });
                              break;
                      }
                  }
              });
            if (result.Success) result.Message += " Success : Declared all consumers ";
        }
        catch (Exception e)
        {
            string message = " Error : failed to declare consumers. Error was : " + e.ToString() + " . ";
            result.Message += message;
            _logger.LogError(result.Message);
            result.Success = false;
        }
        return result;
    }
    public async Task<ResultObj> StartSession(LLMServiceObj? llmServiceObj)
    {
        var result = new ResultObj();
        if (!await ValidateHmacAsync("llmStartSession", llmServiceObj, result)) return result;
        result.Success = false;
        result.Message = "MessageAPI : StartSession : ";
        if (llmServiceObj == null)
        {
            result.Message += " Error : llmServiceObj is null.";
            _logger.LogError(result.Message);
            result.Success = false;
            return result;
        }

        try
        {
            llmServiceObj = await _llmService.StartProcess(llmServiceObj);
            result.Message = llmServiceObj.ResultMessage;
            result.Success = llmServiceObj.ResultSuccess;


        }
        catch (Exception e)
        {
            result.Message = e.Message;
            result.Success = false;
        }

        if (result.Success) _logger.LogInformation(result.Message);
        else _logger.LogError(result.Message);
        return result;
    }

    public async Task<ResultObj> ImageGeneration(ImageGenerationRequest? request)
    {
        var result = new ResultObj { Success = false, Message = "MessageAPI : ImageGeneration : " };
        if (request == null)
        {
            result.Message += " Error : image generation request is null.";
            return result;
        }
        var responseExchange = string.IsNullOrWhiteSpace(request.ResponseExchange)
            ? "oa.imagegen.reply"
            : request.ResponseExchange;
        ImageGenerationResult generation;
        if (_imageGenerationService == null)
        {
            generation = new ImageGenerationResult
            {
                MessageID = request.MessageID,
                AppID = request.AppID,
                Success = false,
                Message = "Image generation service is not configured."
            };
        }
        else
        {
            try
            {
                generation = await _imageGenerationService.GenerateAsync(request).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                generation = new ImageGenerationResult
                {
                    MessageID = request.MessageID,
                    AppID = request.AppID,
                    Success = false,
                    Message = $"Image generation failed: {ex.Message}"
                };
                _logger.LogError(ex, "Image generation handler failed for message {MessageId}.", request.MessageID);
            }
        }

        result.Success = generation.Success;
        result.Message += generation.Message;
        if (_rabbitRepo == null)
        {
            result.Success = false;
            result.Message += " Error : Rabbit publisher is not configured for image generation replies.";
            return result;
        }
        try
        {
            if (string.IsNullOrWhiteSpace(request.RoutingKey))
                await _rabbitRepo.PublishAsync(responseExchange, generation).ConfigureAwait(false);
            else
                await _rabbitRepo.PublishAsync(responseExchange, generation, request.RoutingKey).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            result.Success = false;
            result.Message += $" Error : could not publish image generation reply: {ex.Message}";
            _logger.LogError(ex, "Failed to publish image generation reply for message {MessageId}.", request.MessageID);
        }
        return result;
    }

    public async Task<ResultObj> RemoveSession(LLMServiceObj? llmServiceObj)
    {
        var result = new ResultObj();
        if (!await ValidateHmacAsync("llmRemoveSession", llmServiceObj, result)) return result;
        result.Success = false;
        result.Message = "MessageAPI : RemoveSession : ";
        if (llmServiceObj == null)
        {
            return new ResultObj() { Message = " Error : llmServiceObj is null." };
        }

        try
        {
            result = await _llmService.RemoveAllSessionIdProcesses(llmServiceObj);

        }
        catch (Exception e)
        {
            result.Message = e.Message;
            result.Success = false;
        }

        if (result.Success) _logger.LogInformation(result.Message);
        else _logger.LogError(result.Message);
        return result;
    }


    public async Task<ResultObj> UserInput(LLMServiceObj? serviceObj)
    {
        var result = new ResultObj();
        if (!await ValidateHmacAsync("llmUserInput", serviceObj, result)) return result;
        result.Success = false;
        result.Message = "MessageAPI : UserInput : ";
        if (serviceObj == null)
        {
            result.Message += " Error : serviceObj is null.";
            _logger.LogError(result.Message);
            result.Success = false;
            return result;
        }
        if (serviceObj.UserInput == null)
        {
            result.Message += " Error : serviceObj.UserInput is null";
            _logger.LogError(result.Message);
            result.Success = false;
            return result;
        }
        if (serviceObj.UserInput == "")
        {
            result.Message += " Error : serviceObj.UserInput is empty.";
            _logger.LogError(result.Message);
            result.Success = false;
            return result;
        }
        //_logger.LogInformation($" Start User Input {serviceObj.UserInput}");
        try
        {

            var resultService = await _llmService.SendInputAndGetResponse(serviceObj);
            result.Message += resultService.Message;
            result.Success = resultService.Success;
        }
        catch (Exception e)
        {
            result.Message = e.Message;
            result.Success = false;

        }
        if (!result.Success) _logger.LogError(result.Message);
        return result;
    }

    public async Task<ResultObj> StopRequest(LLMServiceObj? serviceObj)
    {
        var result = new ResultObj();
        if (!await ValidateHmacAsync("llmStopRequest", serviceObj, result)) return result;
        result.Success = false;
        result.Message = "MessageAPI : StopRequest : ";
        if (serviceObj == null)
        {
            result.Message += " Error : serviceObj is null.";
            _logger.LogError(result.Message);
            result.Success = false;
            return result;
        }
        if (serviceObj.UserInput == null)
        {
            result.Message += " Error : serviceObj.UserInput is null";
            _logger.LogError(result.Message);
            result.Success = false;
            return result;
        }

        //_logger.LogInformation($" Start User Input {serviceObj.UserInput}");
        try
        {

            result = await _llmService.StopRequest(serviceObj);

        }
        catch (Exception e)
        {
            result.Message = e.Message;
            result.Success = false;

        }
        if (!result.Success) _logger.LogError(result.Message);
        return result;
    }

    public async Task<ResultObj> QueryIndexResult(QueryIndexRequest? queryIndexRequest)
    {
        var result = new ResultObj();
        result.Success = false;
        result.Message = "MessageAPI : QueryIndexResult : ";

        if (queryIndexRequest == null)
        {
            result.Message += " Error : queryIndexRequest is null.";
            _logger.LogError(result.Message);
            result.Success = false;
            return result;
        }
        if (!await ValidateHmacAsync("queryIndexResult", queryIndexRequest, result, queryIndexRequest.AppID)) return result;

        try
        {
            // Extract the RAG data from the QueryResults
            var ragData = string.Join("\n", queryIndexRequest.QueryResults.Select(qr => qr.Output));

            // Set the result
            result.Success = queryIndexRequest.Success;
            result.Message = queryIndexRequest.Message;
            result.Data = ragData; // Store the RAG data in the ResultObj

            // Signal the completion of the query
            _queryCoordinator.CompleteQuery(queryIndexRequest.MessageID, ragData, queryIndexRequest);
        }
        catch (Exception e)
        {
            result.Message = e.Message;
            result.Success = false;

            // Signal the completion of the query even if it fails
            _queryCoordinator.CompleteQuery(queryIndexRequest.MessageID, string.Empty, queryIndexRequest);
        }

        if (!result.Success) _logger.LogError(result.Message);
        return result;
    }

    public ResultObj GetFunctionRegistry(bool filter = false)
    {
        var result = new ResultObj();
        result.Success = false;
        result.Message = "MessageAPI : GetFunctionRegistry : ";

        try
        {
            string funcRegJson;
            if (filter) funcRegJson = _registryCache.GetFilteredFunctionCatalogJson();
            else funcRegJson = _registryCache.GetFunctionCatalogJson();
            result.Success = true;
            result.Message = $"Success : Got GetFunctionCatalogJson : {funcRegJson}";
            result.Data = funcRegJson;

        }
        catch (Exception e)
        {
            result.Message = e.Message;
            result.Success = false;
        }

        if (!result.Success) _logger.LogError(result.Message);
        else _logger.LogInformation(result.Message);
        return result;
    }

    private async Task<ResultObj> GetFunctionRegistryAsync(BackendControlCommand? command, bool filter)
    {
        var operation = filter ? "getFunctionRegistryFiltered" : "getFunctionRegistry";
        var result = new ResultObj { Success = false, Message = "MessageAPI : GetFunctionRegistry : " };
        if (!await ValidateHmacAsync(operation, command, result)) return result;
        return GetFunctionRegistry(filter);
    }

    private async Task<bool> ValidateHmacAsync(string operation, IBackendSignedMessage? message, ResultObj result)
        => await ValidateHmacAsync(operation, message, result, _serviceID).ConfigureAwait(false);

    private async Task<bool> ValidateHmacAsync(string operation, IBackendSignedMessage? message, ResultObj result, string target)
    {
        if (MessageSecurityPolicyRegistry.Requires(operation, target, MessageProtection.LlmHmac) &&
            message != null && _llmMessageHmacService != null && await _llmMessageHmacService.VerifyAsync(operation, target, message).ConfigureAwait(false)) return true;
        result.Success = false;
        result.Message += " Error : invalid backend HMAC.";
        _logger.LogError("LLM message rejected. Operation={Operation} ServiceID={ServiceID}.", operation, _serviceID);
        return false;
    }
}
