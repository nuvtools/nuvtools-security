using Azure.Core;
using Microsoft.Extensions.DependencyInjection;
using NUnit.Framework;
using NuvTools.Security.AspNetCore.Entra;
using System.Net;

namespace NuvTools.Security.Test;

/// <summary>The calling side: the token for the configured scope reaches the request.</summary>
[TestFixture]
public class EntraWorkloadTokenHandlerTests
{
    private const string Scope = "api://receiver-test/.default";

    [Test]
    public async Task SendsTheTokenForTheScope()
    {
        var credential = new RecordingCredential("token-1");
        var inner = new CapturingHandler();

        using var services = new ServiceCollection()
            .AddSingleton<TokenCredential>(credential)
            .AddHttpClient("receiver", client => client.BaseAddress = new Uri("https://receiver.test/"))
            .AddEntraWorkloadToken(Scope)
            .ConfigurePrimaryHttpMessageHandler(() => inner)
            .Services
            .BuildServiceProvider();

        using var client = services.GetRequiredService<IHttpClientFactory>().CreateClient("receiver");
        using var response = await client.GetAsync(new Uri("ping", UriKind.Relative));

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That(inner.Authorization, Is.EqualTo("Bearer token-1"));
        Assert.That(credential.Scopes, Is.EqualTo(new[] { Scope }));
    }

    [Test]
    public async Task AnExplicitCredentialWinsOverTheContainers()
    {
        var registered = new RecordingCredential("from-container");
        var explicitCredential = new RecordingCredential("explicit");
        var inner = new CapturingHandler();

        using var services = new ServiceCollection()
            .AddSingleton<TokenCredential>(registered)
            .AddHttpClient("receiver", client => client.BaseAddress = new Uri("https://receiver.test/"))
            .AddEntraWorkloadToken(Scope, explicitCredential)
            .ConfigurePrimaryHttpMessageHandler(() => inner)
            .Services
            .BuildServiceProvider();

        using var client = services.GetRequiredService<IHttpClientFactory>().CreateClient("receiver");
        using var _ = await client.GetAsync(new Uri("ping", UriKind.Relative));

        Assert.That(inner.Authorization, Is.EqualTo("Bearer explicit"));
        Assert.That(registered.Scopes, Is.Empty);
    }

    [Test]
    public void AnEmptyScopeIsRefused() =>
        Assert.Throws<ArgumentException>(() => new ServiceCollection().AddHttpClient("receiver").AddEntraWorkloadToken(" "));

    private sealed class RecordingCredential(string token) : TokenCredential
    {
        public List<string> Scopes { get; } = [];

        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
        {
            Scopes.AddRange(requestContext.Scopes);
            return new AccessToken(token, DateTimeOffset.UtcNow.AddHours(1));
        }

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }

    private sealed class CapturingHandler : HttpMessageHandler
    {
        public string? Authorization { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Authorization = request.Headers.Authorization?.ToString();
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }
}
