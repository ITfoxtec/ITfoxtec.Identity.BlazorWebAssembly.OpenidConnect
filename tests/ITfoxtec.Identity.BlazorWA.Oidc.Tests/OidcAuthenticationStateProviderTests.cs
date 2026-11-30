using System.Net;

namespace ITfoxtec.Identity.BlazorWebAssembly.OpenidConnect.Tests;

public class OidcAuthenticationStateProviderTests
{
    [Theory]
    [InlineData("rotated-refresh", "rotated-refresh")]
    [InlineData(null, "original-refresh")]
    public async Task NearExpirySessionRefreshesOnceAndPersistsTokensAsync(string issuedRefresh, string expectedRefresh)
    {
        await using var app = new OidcTestClient();
        await app.StoreSessionAsync(DateTimeOffset.UtcNow.AddSeconds(5), "original-refresh");
        var idToken = app.Issuer.IssueTokens("new-access", refreshToken: issuedRefresh);
        var before = DateTimeOffset.UtcNow;

        Assert.Equal("new-access", await app.Authentication.GetAccessToken());
        Assert.Equal(idToken, await app.Authentication.GetIdToken());

        var exchange = Assert.Single(app.Issuer.TokenRequests);
        Assert.Equal("refresh_token", exchange["grant_type"].ToString());
        Assert.Equal("original-refresh", exchange["refresh_token"].ToString());
        Assert.Equal(app.Settings.ClientId, exchange["client_id"].ToString());
        Assert.Equal("Bearer new-access", app.Issuer.UserInfoAuthorization);
        var saved = await app.Storage.GetItemAsync<OidcUserSession>("user_session");
        Assert.Equal(expectedRefresh, saved.RefreshToken);
        Assert.Equal("session-1", saved.SessionState);
        Assert.Equal(app.Settings.OidcDiscoveryUri, saved.OidcDiscoveryUri);
        var lifetime = TimeSpan.FromSeconds(3600 - app.Settings.TokensExpiresBefore);
        Assert.InRange(saved.ValidUntil, before + lifetime, DateTimeOffset.UtcNow + lifetime);
    }

    [Fact]
    public async Task RefreshForDifferentSubjectDoesNotReplaceStoredTokensAsync()
    {
        await using var app = new OidcTestClient();
        await app.StoreSessionAsync(DateTimeOffset.UtcNow.AddMinutes(-1), "original-refresh");
        app.Issuer.IssueTokens("different-access", subject: "bob");
        var error = await Assert.ThrowsAsync<Exception>(() => app.Authentication.GetAccessToken());

        Assert.Contains("invalid sub claim", error.Message);
        var saved = await app.Storage.GetItemAsync<OidcUserSession>("user_session");
        Assert.Equal("original-access", saved.AccessToken);
        Assert.Equal("alice", Assert.Single(saved.Claims).Value);
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task FailedRefreshClearsSessionAndLeavesUserAnonymousAsync(HttpStatusCode status)
    {
        await using var app = new OidcTestClient();
        await app.StoreSessionAsync(DateTimeOffset.UtcNow.AddMinutes(-1), "expired-refresh");
        app.Issuer.TokenStatus = status;
        app.Issuer.TokenResponse = new { error = "invalid_grant" };

        await Assert.ThrowsAsync<TokenUnavailableException>(() => app.Authentication.GetAccessToken());
        Assert.Null(await app.Storage.GetItemAsync<OidcUserSession>("user_session"));
        Assert.False((await app.Authentication.GetAuthenticationStateAsync()).User.Identity.IsAuthenticated);
        Assert.Single(app.Issuer.TokenRequests);
    }

    [Theory]
    [InlineData(false, null)]
    [InlineData(true, "original-id")]
    public async Task ExpiredSessionIsRemovedAndIdTokenIsAvailableOnlyForExplicitReadAsync(bool readInvalidSession, string expectedIdToken)
    {
        await using var app = new OidcTestClient();
        await app.StoreSessionAsync(DateTimeOffset.UtcNow.AddMinutes(-1));

        Assert.Equal(expectedIdToken, await app.Authentication.GetIdToken(readInvalidSession));
        Assert.Null(await app.Authentication.GetIdToken(true));
        Assert.Empty(app.Issuer.TokenRequests);
    }

    [Fact]
    public async Task ValidationMonitorLogsOutWhenUserInfoRejectsTheCurrentTokenAsync()
    {
        await using var app = new OidcTestClient(settings => settings.SessionValidationIntervalSeconds = 1);
        app.Issuer.UserInfoStatus = HttpStatusCode.Unauthorized;
        var loggedOut = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        app.Authentication.LogoutDetected += (_, _) => loggedOut.TrySetResult();
        await app.StoreSessionAsync(DateTimeOffset.UtcNow.AddHours(1));

        await loggedOut.Task.WaitAsync(TimeSpan.FromSeconds(15));

        Assert.Equal("Bearer original-access", app.Issuer.UserInfoAuthorization);
        Assert.Null(await app.Authentication.GetAccessToken());
        Assert.False((await app.Authentication.GetAuthenticationStateAsync()).User.Identity.IsAuthenticated);
    }
}
