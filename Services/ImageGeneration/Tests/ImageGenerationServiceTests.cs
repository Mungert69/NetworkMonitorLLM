using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Moq.Protected;
using NetworkMonitor.Objects;
using Xunit;

namespace NetworkMonitor.LLM.Services.ImageGeneration;

public sealed class ImageGenerationServiceTests
{
    private static IConfiguration Config(Dictionary<string, string?> values) =>
        new ConfigurationBuilder().AddInMemoryCollection(values).Build();

    [Fact]
    public async Task GenerateAsync_SendsGenericRequestAndParsesBase64()
    {
        const string base64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
        string? requestBody = null;
        string? authorization = null;
        string? extraHeader = null;
        var handler = new Mock<HttpMessageHandler>();
        handler.Protected()
            .Setup<Task<HttpResponseMessage>>("SendAsync", ItExpr.IsAny<HttpRequestMessage>(), ItExpr.IsAny<CancellationToken>())
            .Callback<HttpRequestMessage, CancellationToken>((request, _) =>
            {
                requestBody = request.Content?.ReadAsStringAsync().GetAwaiter().GetResult();
                authorization = request.Headers.Authorization?.ToString();
                extraHeader = request.Headers.TryGetValues("X-Test", out var values) ? values.FirstOrDefault() : null;
            })
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    JsonSerializer.Serialize(new { data = new[] { new { b64_json = base64 } } }),
                    Encoding.UTF8,
                    "application/json")
            });
        var config = Config(new Dictionary<string, string?>
        {
            ["ImageGeneration:Url"] = "https://image.test/v1/generate",
            ["ImageGeneration:ApiKey"] = "secret-key",
            ["ImageGeneration:Model"] = "generic-image-model",
            ["ImageGeneration:ExtraHeaders:X-Test"] = "yes",
            ["ImageGeneration:RequestFields:n"] = "1",
            ["ImageGeneration:RequestFields:size"] = "1024x1024"
        });
        var service = new ImageGenerationService(config, NullLogger<ImageGenerationService>.Instance, new HttpClient(handler.Object));

        var result = await service.GenerateAsync(new ImageGenerationRequest { MessageID = "m1", AppID = "data", Prompt = "A clean network diagram" });

        Assert.True(result.Success, result.Message);
        Assert.Equal("m1", result.MessageID);
        Assert.Single(result.Images);
        Assert.Equal(base64, result.Images[0].Base64);
        Assert.Equal("Bearer secret-key", authorization);
        Assert.Equal("yes", extraHeader);
        Assert.NotNull(requestBody);
        using var doc = JsonDocument.Parse(requestBody!);
        Assert.Equal("generic-image-model", doc.RootElement.GetProperty("model").GetString());
        Assert.Equal("A clean network diagram", doc.RootElement.GetProperty("prompt").GetString());
        Assert.Equal(1, doc.RootElement.GetProperty("n").GetInt32());
        Assert.Equal("1024x1024", doc.RootElement.GetProperty("size").GetString());
    }

    [Fact]
    public async Task GenerateAsync_DownloadsUrlResponseToBase64()
    {
        var imageBytes = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
        var handler = new Mock<HttpMessageHandler>();
        handler.Protected()
            .Setup<Task<HttpResponseMessage>>("SendAsync",
                ItExpr.Is<HttpRequestMessage>(request => request.Method == HttpMethod.Post),
                ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"images\":[{\"image_url\":\"https://cdn.test/generated.png\"}]}", Encoding.UTF8, "application/json")
            });
        handler.Protected()
            .Setup<Task<HttpResponseMessage>>("SendAsync",
                ItExpr.Is<HttpRequestMessage>(request => request.Method == HttpMethod.Get),
                ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(imageBytes)
            });
        var config = Config(new Dictionary<string, string?>
        {
            ["ImageGeneration:Url"] = "https://image.test/generate",
            ["ImageGeneration:ApiKey"] = "secret-key"
        });
        var service = new ImageGenerationService(config, NullLogger<ImageGenerationService>.Instance, new HttpClient(handler.Object));

        var result = await service.GenerateAsync(new ImageGenerationRequest { Prompt = "A diagram" });

        Assert.True(result.Success, result.Message);
        Assert.Equal(Convert.ToBase64String(imageBytes), result.Images.Single().Base64);
    }

    [Fact]
    public async Task GenerateAsync_ParsesRawBinaryImageResponse()
    {
        var imageBytes = new byte[] { 9, 8, 7, 6 };
        var handler = new Mock<HttpMessageHandler>();
        handler.Protected()
            .Setup<Task<HttpResponseMessage>>("SendAsync", ItExpr.IsAny<HttpRequestMessage>(), ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(imageBytes)
                {
                    Headers = { ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("image/png") }
                }
            });
        var config = Config(new Dictionary<string, string?>
        {
            ["ImageGeneration:Url"] = "https://image.test/generate",
            ["ImageGeneration:ApiKey"] = "secret-key"
        });
        var service = new ImageGenerationService(config, NullLogger<ImageGenerationService>.Instance, new HttpClient(handler.Object));

        var result = await service.GenerateAsync(new ImageGenerationRequest { Prompt = "A diagram" });

        Assert.True(result.Success, result.Message);
        Assert.Equal(Convert.ToBase64String(imageBytes), result.Images.Single().Base64);
    }

    [Fact]
    public async Task GenerateAsync_ReturnsFailureWhenConfigurationOrProviderFails()
    {
        var noUrl = new ImageGenerationService(
            Config(new Dictionary<string, string?>()),
            NullLogger<ImageGenerationService>.Instance,
            new HttpClient(new Mock<HttpMessageHandler>().Object));
        var result = await noUrl.GenerateAsync(new ImageGenerationRequest { Prompt = "A diagram" });
        Assert.False(result.Success);
        Assert.Contains("Url is not configured", result.Message);

        var handler = new Mock<HttpMessageHandler>();
        handler.Protected()
            .Setup<Task<HttpResponseMessage>>("SendAsync", ItExpr.IsAny<HttpRequestMessage>(), ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.BadRequest)
            {
                Content = new StringContent("{\"error\":\"bad request\"}", Encoding.UTF8, "application/json")
            });
        var service = new ImageGenerationService(
            Config(new Dictionary<string, string?>
            {
                ["ImageGeneration:Url"] = "https://image.test/generate",
                ["ImageGeneration:ApiKey"] = "secret-key"
            }),
            NullLogger<ImageGenerationService>.Instance,
            new HttpClient(handler.Object));
        result = await service.GenerateAsync(new ImageGenerationRequest { Prompt = "A diagram" });
        Assert.False(result.Success);
        Assert.Contains("HTTP 400", result.Message);
    }
}
