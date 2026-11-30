using System.Net;

namespace ITfoxtec.Identity.BlazorWebAssembly.OpenidConnect.Tests;

public class AccessTokenMessageHandlerTests
{
    [Theory]
    [InlineData(false, "https://app.example.test/app/orders", true)]
    [InlineData(false, "https://app.example.test/other/orders", false)]
    [InlineData(false, "https://another.example.test/app/orders", false)]
    [InlineData(true, "https://api.example.test/v1/orders", true)]
    [InlineData(true, "https://api.example.test/v2/orders", false)]
    [InlineData(true, "https://app.example.test/app/orders", false)]
    public async Task SendsBearerTokenOnlyToAnAuthorisedDestinationAsync(bool configureApi, string destination, bool expectsToken)
    {
        await using var app = new OidcTestClient();
        await app.StoreSessionAsync(DateTimeOffset.UtcNow.AddHours(1), "unused-refresh");
        var transport = new RecordingHandler();
        using var client = new HttpClient(new AccessTokenMessageHandler(app.Navigation, app.Client, app.Authentication)
        {
            AuthorizedUris = configureApi ? ["https://api.example.test/v1/"] : null,
            InnerHandler = transport
        });

        using var response = await client.GetAsync(destination);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(1, transport.Requests);
        Assert.Equal(expectsToken ? "Bearer original-access" : null, transport.Authorization);
        Assert.Empty(app.Issuer.TokenRequests);
    }

    [Fact]
    public async Task AuthorisedRequestWithoutSessionFailsBeforeTransportAsync()
    {
        await using var app = new OidcTestClient();
        var transport = new RecordingHandler();
        using var client = new HttpClient(new AccessTokenMessageHandler(app.Navigation, app.Client, app.Authentication)
        {
            InnerHandler = transport
        });

        await Assert.ThrowsAsync<TokenUnavailableException>(() => client.GetAsync(OidcTestClient.StartUri));
        Assert.Equal(0, transport.Requests);
    }

    private sealed class RecordingHandler : HttpMessageHandler
    {
        internal int Requests { get; private set; }
        internal string Authorization { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            Authorization = request.Headers.Authorization?.ToString();
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }
}
