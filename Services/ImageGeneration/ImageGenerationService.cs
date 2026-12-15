using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using NetworkMonitor.Objects;
using NetworkMonitor.Utils.Helpers;

namespace NetworkMonitor.LLM.Services.ImageGeneration;

/// <summary>
/// Generic image-generation service for NetworkMonitorLLM. It owns the
/// provider-neutral URL/key/model configuration and HTTP interaction, and is
/// injected into the existing Rabbit listener as a normal DI service.
/// Responses are resolved to base64 so Data never needs outbound HTTP access.
/// </summary>
public sealed class ImageGenerationService : IImageGenerationService
{
    private readonly string _url;
    private readonly string _apiKey;
    private readonly string _model;
    private readonly string _authHeader;
    private readonly string _authScheme;
    private readonly string _apiKeyQueryParameter;
    private readonly Dictionary<string, string> _extraHeaders;
    private readonly JsonObject _requestFields;
    private readonly int _timeoutSeconds;
    private readonly HttpClient _client;
    private readonly ILogger<ImageGenerationService> _logger;

    public ImageGenerationService(
        IConfiguration configuration,
        ILogger<ImageGenerationService> logger,
        HttpClient? client = null)
    {
        var section = configuration.GetSection("ImageGeneration");
        _url = (section["Url"] ?? "").Trim();
        _apiKey = GetConfigHelper.GetConfigValue(logger, configuration, "ImageGeneration:ApiKey", "") ?? "";
        _model = (section["Model"] ?? "").Trim();
        _authHeader = section["AuthHeader"]?.Trim() ?? "Authorization";
        _authScheme = section["AuthScheme"]?.Trim() ?? "Bearer";
        _apiKeyQueryParameter = (section["ApiKeyQueryParameter"] ?? "").Trim();
        _timeoutSeconds = int.TryParse(section["TimeoutSeconds"], out var timeout) && timeout > 0
            ? timeout
            : 120;
        _extraHeaders = section.GetSection("ExtraHeaders").GetChildren()
            .Where(child => !string.IsNullOrWhiteSpace(child.Key))
            .ToDictionary(child => child.Key, child => child.Value ?? "", StringComparer.OrdinalIgnoreCase);
        _requestFields = BuildRequestFields(section.GetSection("RequestFields"));
        _client = client ?? new HttpClient();
        _logger = logger;
    }

    public bool IsConfigured => !string.IsNullOrWhiteSpace(_url);

    public async Task<ImageGenerationResult> GenerateAsync(
        ImageGenerationRequest request,
        CancellationToken cancellationToken = default)
    {
        var result = new ImageGenerationResult
        {
            MessageID = request?.MessageID ?? "",
            AppID = request?.AppID ?? "",
            Success = false
        };
        if (request == null || string.IsNullOrWhiteSpace(request.Prompt))
        {
            result.Message = "Image generation prompt is required.";
            return result;
        }
        if (string.IsNullOrWhiteSpace(_url))
        {
            result.Message = "ImageGeneration:Url is not configured.";
            return result;
        }
        if (!Uri.TryCreate(_url, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            result.Message = "ImageGeneration:Url must be an absolute http(s) URL.";
            return result;
        }

        var requestUri = BuildRequestUri(uri);
        var payload = (JsonObject)_requestFields.DeepClone();
        if (!string.IsNullOrWhiteSpace(_model)) payload["model"] = _model;
        payload["prompt"] = request.Prompt.Trim();

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(_timeoutSeconds));
        try
        {
            using var httpRequest = new HttpRequestMessage(HttpMethod.Post, requestUri)
            {
                Content = new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json")
            };
            if (!string.IsNullOrWhiteSpace(_authHeader) && !string.IsNullOrWhiteSpace(_apiKey))
            {
                var authValue = string.IsNullOrWhiteSpace(_authScheme)
                    ? _apiKey
                    : $"{_authScheme} {_apiKey}";
                httpRequest.Headers.TryAddWithoutValidation(_authHeader, authValue);
            }
            foreach (var header in _extraHeaders)
                httpRequest.Headers.TryAddWithoutValidation(header.Key, header.Value);

            _logger.LogInformation("Calling image endpoint {Host}{Path}.", uri.Host, uri.AbsolutePath);
            using var response = await _client.SendAsync(httpRequest, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token)
                .ConfigureAwait(false);
            var mediaType = response.Content.Headers.ContentType?.MediaType ?? "";
            var responseBytes = await response.Content.ReadAsByteArrayAsync(timeoutCts.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                var errorBody = responseBytes.Length > 0 ? Encoding.UTF8.GetString(responseBytes) : "";
                result.Message = $"Image API returned HTTP {(int)response.StatusCode} {response.ReasonPhrase}: {Truncate(errorBody, 800)}";
                return result;
            }

            if (mediaType.StartsWith("image/", StringComparison.OrdinalIgnoreCase))
            {
                result.Success = true;
                result.Message = "Image generated.";
                result.Images.Add(new GeneratedImageData { Base64 = Convert.ToBase64String(responseBytes) });
                return result;
            }

            var body = responseBytes.Length > 0 ? Encoding.UTF8.GetString(responseBytes) : "";
            if (string.IsNullOrWhiteSpace(body))
            {
                result.Message = "Image API returned an empty response.";
                return result;
            }

            List<GeneratedImageData> images;
            try
            {
                images = ExtractImages(body);
            }
            catch (JsonException ex)
            {
                result.Message = $"Image API response was not valid JSON or an image payload: {ex.Message}. Body: {Truncate(body, 500)}";
                return result;
            }

            if (images.Count == 0)
            {
                foreach (var url in ExtractImageUrls(body))
                {
                    if (url.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
                    {
                        if (TryExtractDataUriBase64(url, out var dataUriBase64))
                            images.Add(new GeneratedImageData { Base64 = dataUriBase64 });
                        continue;
                    }
                    try
                    {
                        using var imageResponse = await _client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token)
                            .ConfigureAwait(false);
                        imageResponse.EnsureSuccessStatusCode();
                        var bytes = await imageResponse.Content.ReadAsByteArrayAsync(timeoutCts.Token).ConfigureAwait(false);
                        if (bytes.Length > 0)
                            images.Add(new GeneratedImageData { Base64 = Convert.ToBase64String(bytes) });
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning(ex, "Failed to download generated image URL from provider response.");
                    }
                }
            }

            if (images.Count == 0)
            {
                result.Message = $"Image API response did not contain usable image data. Body: {Truncate(body, 500)}";
                return result;
            }
            result.Success = true;
            result.Message = "Image generated.";
            result.Images = images;
            return result;
        }
        catch (OperationCanceledException)
        {
            result.Message = cancellationToken.IsCancellationRequested
                ? "Image generation request was cancelled."
                : $"Image generation timed out after {_timeoutSeconds} seconds.";
            _logger.LogWarning("Image generation request {MessageId} was cancelled or timed out.", result.MessageID);
            return result;
        }
        catch (Exception ex)
        {
            result.Message = $"Image generation request failed: {ex.Message}";
            _logger.LogError(ex, "Image generation request {MessageId} failed.", result.MessageID);
            return result;
        }
    }

    private string BuildRequestUri(Uri uri)
    {
        if (string.IsNullOrWhiteSpace(_apiKeyQueryParameter) || string.IsNullOrWhiteSpace(_apiKey))
            return uri.ToString();
        var builder = new UriBuilder(uri);
        var existing = builder.Query.TrimStart('?');
        var pair = $"{Uri.EscapeDataString(_apiKeyQueryParameter)}={Uri.EscapeDataString(_apiKey)}";
        builder.Query = string.IsNullOrWhiteSpace(existing) ? pair : $"{existing}&{pair}";
        return builder.Uri.ToString();
    }

    private static List<GeneratedImageData> ExtractImages(string json)
    {
        using var document = JsonDocument.Parse(json);
        var images = new List<GeneratedImageData>();

        void Visit(JsonElement element)
        {
            switch (element.ValueKind)
            {
                case JsonValueKind.Object:
                {
                    string? base64 = null;
                    string revisedPrompt = "";
                    foreach (var property in element.EnumerateObject())
                    {
                        var name = property.Name;
                        if (property.Value.ValueKind == JsonValueKind.String)
                        {
                            var value = property.Value.GetString() ?? "";
                            if (IsBase64Name(name))
                            {
                                if (TryNormalizeBase64(value, out var normalized))
                                    base64 = normalized;
                            }
                            else if (string.Equals(name, "revised_prompt", StringComparison.OrdinalIgnoreCase))
                            {
                                revisedPrompt = value;
                            }
                            else if (string.Equals(name, "image", StringComparison.OrdinalIgnoreCase) &&
                                     value.StartsWith("data:", StringComparison.OrdinalIgnoreCase) &&
                                     TryExtractDataUriBase64(value, out var inlineBase64))
                            {
                                base64 = inlineBase64;
                            }
                        }
                        else
                        {
                            Visit(property.Value);
                        }
                    }

                    if (!string.IsNullOrWhiteSpace(base64))
                        images.Add(new GeneratedImageData { Base64 = base64, RevisedPrompt = revisedPrompt });
                    break;
                }
                case JsonValueKind.Array:
                    foreach (var item in element.EnumerateArray()) Visit(item);
                    break;
                case JsonValueKind.String:
                {
                    var value = element.GetString() ?? "";
                    if (value.StartsWith("data:", StringComparison.OrdinalIgnoreCase) &&
                        TryExtractDataUriBase64(value, out var dataUriBase64))
                        images.Add(new GeneratedImageData { Base64 = dataUriBase64 });
                    else if (LooksLikeBase64(value))
                        images.Add(new GeneratedImageData { Base64 = NormalizeBase64(value) });
                    break;
                }
            }
        }

        Visit(document.RootElement);
        return images;
    }

    private static List<string> ExtractImageUrls(string json)
    {
        using var document = JsonDocument.Parse(json);
        var urls = new List<string>();
        void Visit(JsonElement element)
        {
            switch (element.ValueKind)
            {
                case JsonValueKind.Object:
                    foreach (var property in element.EnumerateObject())
                    {
                        if (property.Value.ValueKind == JsonValueKind.String &&
                            IsUrlName(property.Name))
                        {
                            var value = property.Value.GetString() ?? "";
                            if (value.StartsWith("data:", StringComparison.OrdinalIgnoreCase) || IsHttpUrl(value))
                                urls.Add(value);
                        }
                        else
                        {
                            Visit(property.Value);
                        }
                    }
                    break;
                case JsonValueKind.Array:
                    foreach (var item in element.EnumerateArray()) Visit(item);
                    break;
                case JsonValueKind.String:
                    var stringValue = element.GetString() ?? "";
                    if (IsHttpUrl(stringValue)) urls.Add(stringValue);
                    break;
            }
        }
        Visit(document.RootElement);
        return urls.Distinct(StringComparer.Ordinal).ToList();
    }

    private static bool IsBase64Name(string name)
    {
        var normalized = name.Replace("_", "", StringComparison.Ordinal).Replace("-", "", StringComparison.Ordinal);
        return normalized.Equals("b64json", StringComparison.OrdinalIgnoreCase) ||
               normalized.Equals("b64", StringComparison.OrdinalIgnoreCase) ||
               normalized.Equals("base64", StringComparison.OrdinalIgnoreCase) ||
               normalized.Equals("base64json", StringComparison.OrdinalIgnoreCase) ||
               normalized.Equals("imagebase64", StringComparison.OrdinalIgnoreCase) ||
               normalized.Equals("bytesbase64encoded", StringComparison.OrdinalIgnoreCase) ||
               normalized.Equals("imagebytes", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsUrlName(string name)
    {
        var normalized = name.Replace("_", "", StringComparison.Ordinal).Replace("-", "", StringComparison.Ordinal);
        return normalized.Equals("url", StringComparison.OrdinalIgnoreCase) ||
               normalized.Equals("imageurl", StringComparison.OrdinalIgnoreCase) ||
               normalized.Equals("imageuri", StringComparison.OrdinalIgnoreCase) ||
               normalized.Equals("uri", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsHttpUrl(string? value) =>
        !string.IsNullOrWhiteSpace(value) &&
        (value.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
         value.StartsWith("https://", StringComparison.OrdinalIgnoreCase));

    private static bool TryExtractDataUriBase64(string value, out string base64)
    {
        base64 = "";
        var comma = value.IndexOf(',');
        if (comma <= 0) return false;
        if (!value.StartsWith("data:", StringComparison.OrdinalIgnoreCase) ||
            !value[..comma].Contains(";base64", StringComparison.OrdinalIgnoreCase))
            return false;
        return TryNormalizeBase64(value[(comma + 1)..], out base64);
    }

    private static bool TryNormalizeBase64(string value, out string normalized)
    {
        normalized = "";
        if (string.IsNullOrWhiteSpace(value)) return false;
        if (value.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
            return TryExtractDataUriBase64(value, out normalized);
        var compact = new string(value.Where(c => !char.IsWhiteSpace(c)).ToArray());
        if (compact.Length < 16) return false;
        try
        {
            _ = Convert.FromBase64String(compact);
        }
        catch (FormatException)
        {
            return false;
        }
        normalized = compact;
        return true;
    }

    private static string NormalizeBase64(string value) =>
        new string(value.Where(c => !char.IsWhiteSpace(c)).ToArray());

    private static bool LooksLikeBase64(string value)
    {
        var compact = value.Trim();
        return compact.Length >= 100 &&
               compact.All(c => char.IsLetterOrDigit(c) || c == '+' || c == '/' || c == '=' || char.IsWhiteSpace(c));
    }

    private static JsonObject BuildRequestFields(IConfigurationSection section)
    {
        var result = new JsonObject();
        foreach (var child in section.GetChildren())
            result[child.Key] = ConvertSection(child);
        return result;
    }

    private static JsonNode? ConvertSection(IConfigurationSection section)
    {
        var children = section.GetChildren().ToList();
        if (children.Count == 0) return ConvertScalar(section.Value);
        if (children.All(child => int.TryParse(child.Key, NumberStyles.Integer, CultureInfo.InvariantCulture, out _)))
        {
            var array = new JsonArray();
            foreach (var child in children.OrderBy(child => int.Parse(child.Key, CultureInfo.InvariantCulture)))
                array.Add(ConvertSection(child));
            return array;
        }
        var obj = new JsonObject();
        foreach (var child in children)
            obj[child.Key] = ConvertSection(child);
        return obj;
    }

    private static JsonNode? ConvertScalar(string? value)
    {
        if (value == null) return null;
        var trimmed = value.Trim();
        if (bool.TryParse(trimmed, out var boolValue)) return JsonValue.Create(boolValue);
        if (long.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out var longValue))
            return JsonValue.Create(longValue);
        if (double.TryParse(trimmed, NumberStyles.Float, CultureInfo.InvariantCulture, out var doubleValue))
            return JsonValue.Create(doubleValue);
        if ((trimmed.StartsWith("{", StringComparison.Ordinal) && trimmed.EndsWith("}", StringComparison.Ordinal)) ||
            (trimmed.StartsWith("[", StringComparison.Ordinal) && trimmed.EndsWith("]", StringComparison.Ordinal)))
        {
            try { return JsonNode.Parse(trimmed); } catch { }
        }
        return JsonValue.Create(value);
    }

    private static string Truncate(string? value, int max)
    {
        var text = (value ?? "").Trim();
        return text.Length <= max ? text : text[..max] + "…";
    }
}
