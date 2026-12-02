using System;
using Microsoft.Extensions.DependencyInjection;
using NetworkMonitor.LLM.Services;
using NetworkMonitor.Objects;
using NetworkMonitor.Objects.Byok;
using NetworkMonitor.Objects.ServiceMessage;
using NetworkMonitor.Utils;
using Xunit;

namespace NetworkMonitorLLM.Tests.Services
{
    public class ByokRunnerFactoryTests
    {
        private const string KeyMaterial = "unit-test-byok-key-material";

        private static IServiceProvider CreateProvider(MLParams? mlParams = null, string keyMaterial = KeyMaterial)
        {
            var services = new ServiceCollection();
            services.AddSingleton(new SystemParams { EnableByok = true, ByokEncryptKey = keyMaterial });
            services.AddSingleton(mlParams ?? new MLParams());
            return services.BuildServiceProvider();
        }

        private static LLMServiceObj CreateServiceObj(ByokLlmConfig? byok) => new()
        {
            Byok = byok,
        };

        [Fact]
        public void BuildSessionParams_ThrowsWhenConfigMissing()
        {
            var ex = Assert.Throws<InvalidOperationException>(() =>
                ByokRunnerFactory.BuildSessionParams(CreateProvider(), CreateServiceObj(null)));
            Assert.Contains("without provider configuration", ex.Message);
        }

        [Fact]
        public void BuildSessionParams_ThrowsForUnsupportedProvider()
        {
            var byok = new ByokLlmConfig
            {
                Provider = "custom-untrusted-endpoint",
                ChatCompletionsUrl = "https://evil.example.com/v1/chat/completions",
                EncryptedApiKey = "irrelevant",
            };

            var ex = Assert.Throws<InvalidOperationException>(() =>
                ByokRunnerFactory.BuildSessionParams(CreateProvider(), CreateServiceObj(byok)));
            Assert.Contains("Unsupported BYOK provider", ex.Message);
        }

        [Fact]
        public void BuildSessionParams_ThrowsForUrlOutsideCatalog()
        {
            var byok = new ByokLlmConfig
            {
                Provider = "openai",
                ChatCompletionsUrl = "https://evil.example.com/v1/chat/completions",
                EncryptedApiKey = AesOperation.EncryptString(KeyMaterial, "sk-test"),
            };

            var ex = Assert.Throws<InvalidOperationException>(() =>
                ByokRunnerFactory.BuildSessionParams(CreateProvider(), CreateServiceObj(byok)));
            Assert.Contains("allowed provider catalog", ex.Message);
        }

        [Fact]
        public void BuildSessionParams_ThrowsWhenKeyedProviderHasNoCiphertext()
        {
            var byok = new ByokLlmConfig
            {
                Provider = "openai",
                ChatCompletionsUrl = "https://api.openai.com/v1/chat/completions",
                EncryptedApiKey = "",
            };

            var ex = Assert.Throws<InvalidOperationException>(() =>
                ByokRunnerFactory.BuildSessionParams(CreateProvider(), CreateServiceObj(byok)));
            Assert.Contains("missing an API key", ex.Message);
        }

        [Fact]
        public void BuildSessionParams_ThrowsWhenKeyMaterialMissing()
        {
            var byok = new ByokLlmConfig
            {
                Provider = "openai",
                ChatCompletionsUrl = "https://api.openai.com/v1/chat/completions",
                EncryptedApiKey = AesOperation.EncryptString(KeyMaterial, "sk-test"),
            };

            var ex = Assert.Throws<InvalidOperationException>(() =>
                ByokRunnerFactory.BuildSessionParams(
                    CreateProvider(keyMaterial: ""),
                    CreateServiceObj(byok)));
            Assert.Contains("no ByokEncryptKey", ex.Message);
        }

        [Fact]
        public void BuildSessionParams_ThrowsWhenCiphertextCannotBeDecrypted()
        {
            var byok = new ByokLlmConfig
            {
                Provider = "openai",
                ChatCompletionsUrl = "https://api.openai.com/v1/chat/completions",
                EncryptedApiKey = "not-valid-ciphertext",
            };

            var ex = Assert.Throws<InvalidOperationException>(() =>
                ByokRunnerFactory.BuildSessionParams(CreateProvider(), CreateServiceObj(byok)));
            Assert.Contains("could not be decrypted", ex.Message);
        }

        [Fact]
        public void BuildSessionParams_DecryptsKeyAndMapsProviderSettings()
        {
            var original = new MLParams
            {
                LlmHFUrl = "https://original.example.com",
                LlmHFKey = "original-key",
                LlmHFModelID = "original-model",
            };
            var byok = new ByokLlmConfig
            {
                Provider = "groq",
                Model = "llama-3.3-70b-versatile",
                ChatCompletionsUrl = "https://api.groq.com/openai/v1/chat/completions",
                EncryptedApiKey = AesOperation.EncryptString(KeyMaterial, "sk-groq-secret"),
                SupportsFunctionCalling = true,
                UseToolRoleForFunctionResponses = true,
            };

            var result = ByokRunnerFactory.BuildSessionParams(
                CreateProvider(original),
                CreateServiceObj(byok));

            Assert.True(result.LlmUseHF);
            Assert.Equal("HuggingFace", result.LlmProvider);
            Assert.Equal("https://api.groq.com/openai/v1/chat/completions", result.LlmHFUrl);
            Assert.Equal("llama-3.3-70b-versatile", result.LlmHFModelID);
            Assert.Equal("sk-groq-secret", result.LlmHFKey);
            Assert.Equal("gpt", result.LlmHFModelVersion);
            Assert.Equal("Unknown", result.LlmHfProvider);
            Assert.True(result.LlmHfSupportsFunctionCalling);
            Assert.True(result.LlmUseToolRoleForFunctionResponses);

            // The shared configuration must not be mutated by a session.
            Assert.Equal("https://original.example.com", original.LlmHFUrl);
            Assert.Equal("original-key", original.LlmHFKey);
            Assert.Equal("original-model", original.LlmHFModelID);
        }

        [Fact]
        public void BuildSessionParams_UsesDefaultModelWhenModelBlank()
        {
            var byok = new ByokLlmConfig
            {
                Provider = "deepseek",
                Model = "",
                ChatCompletionsUrl = "https://api.deepseek.com/v1/chat/completions",
                EncryptedApiKey = AesOperation.EncryptString(KeyMaterial, "sk-deepseek"),
            };

            var result = ByokRunnerFactory.BuildSessionParams(CreateProvider(), CreateServiceObj(byok));

            Assert.Equal("deepseek-chat", result.LlmHFModelID);
        }

        [Fact]
        public void BuildSessionParams_LocalProviderUsesEmptyKey()
        {
            var byok = new ByokLlmConfig
            {
                Provider = "ollama",
                Model = "llama3.1",
                ChatCompletionsUrl = "http://localhost:11434/v1/chat/completions",
                EncryptedApiKey = "",
            };

            var result = ByokRunnerFactory.BuildSessionParams(CreateProvider(), CreateServiceObj(byok));

            Assert.Equal("", result.LlmHFKey);
            Assert.Equal("http://localhost:11434/v1/chat/completions", result.LlmHFUrl);
            Assert.Equal("llama3.1", result.LlmHFModelID);
        }
    }
}
