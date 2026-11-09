using Azure.Core;
using Microsoft.Extensions.DependencyInjection;

namespace NuvTools.Security.AspNetCore.Entra;

/// <summary>Adds the Entra workload token to an outgoing <see cref="HttpClient"/>.</summary>
public static class HttpClientBuilderExtensions
{
    /// <summary>
    /// Sends an Entra workload token for <paramref name="scope"/> on every request of this client, for
    /// an API that admits callers with <see cref="AuthenticationBuilderExtensions.AddEntraWorkload"/>.
    /// </summary>
    /// <param name="builder">The client's builder.</param>
    /// <param name="scope">The receiving API's scope, usually its application ID URI followed by <c>/.default</c>.</param>
    /// <param name="credential">
    /// The identity to ask for the token. When null, the <see cref="TokenCredential"/> registered in the
    /// container is used, so the app decides once which identity it calls with.
    /// </param>
    public static IHttpClientBuilder AddEntraWorkloadToken(
        this IHttpClientBuilder builder, string scope, TokenCredential? credential = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentException.ThrowIfNullOrWhiteSpace(scope);

        return builder.AddHttpMessageHandler(services =>
            new EntraWorkloadTokenHandler(credential ?? services.GetRequiredService<TokenCredential>(), scope));
    }
}
