using Azure.Core;
using System.Net.Http.Headers;

namespace NuvTools.Security.AspNetCore.Entra;

/// <summary>
/// The calling side of <see cref="AuthenticationBuilderExtensions.AddEntraWorkload"/>: puts an Entra
/// workload token for one scope on every request.
/// </summary>
/// <remarks>
/// The credential is normally the app's managed identity (<c>DefaultAzureCredential</c>, selected by
/// <c>AZURE_CLIENT_ID</c>). It caches the token and renews it before it expires, so asking on every
/// request reaches Entra about once an hour. Nothing on either side holds a secret.
/// </remarks>
/// <param name="credential">The identity the token is issued to.</param>
/// <param name="scope">The receiving API's scope, usually its application ID URI followed by <c>/.default</c>.</param>
public class EntraWorkloadTokenHandler(TokenCredential credential, string scope) : DelegatingHandler
{
    /// <inheritdoc />
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        var token = await credential.GetTokenAsync(new TokenRequestContext([scope]), cancellationToken).ConfigureAwait(false);

        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Token);

        return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
    }
}
