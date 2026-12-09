using System.Net;
using Microsoft.AspNetCore.WebUtilities;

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
        Assert.Null(app.Issuer.UserInfoAuthorization);
        var saved = await app.Storage.GetItemAsync<OidcUserSession>("user_session");
        Assert.Equal(expectedRefresh, saved.RefreshToken);
        Assert.Null(saved.LoginNonce);
        Assert.Equal("session-1", saved.SessionState);
        Assert.Equal(app.Settings.OidcDiscoveryUri, saved.OidcDiscoveryUri);
        var lifetime = TimeSpan.FromSeconds(3600 - app.Settings.TokensExpiresBefore);
        Assert.InRange(saved.ValidUntil, before + lifetime, DateTimeOffset.UtcNow + lifetime);
    }

    [Fact]
    public async Task LegacySessionRefreshesWithANonceWithoutAdoptingItAsync()
    {
        await using var app = new OidcTestClient();
        await app.StoreSessionAsync(DateTimeOffset.UtcNow, "original-refresh");
        app.Issuer.IssueTokens("new-access", "different-nonce");

        Assert.Equal("new-access", await app.Authentication.GetAccessToken());
        var saved = await app.Storage.GetItemAsync<OidcUserSession>("user_session");
        Assert.Null(saved.LoginNonce);
    }

    [Fact]
    public async Task RefreshChecksTheLoginNonceAfterAnEarlierRefreshOmittedItAsync()
    {
        await using var app = new OidcTestClient();
        await app.Client.LoginAsync();
        var query = QueryHelpers.ParseQuery(new Uri(app.Navigation.Destination).Query);
        var loginNonce = query["nonce"].ToString();
        app.Issuer.IssueTokens("login-access", loginNonce, "original-refresh");
        await app.Client.LoginCallBackAsync($"{query["redirect_uri"]}?code=code-1&state={query["state"]}");

        var session = await app.Storage.GetItemAsync<OidcUserSession>("user_session");
        session.ValidUntil = DateTimeOffset.UtcNow;
        app.Issuer.IssueTokens("new-access");
        session = await app.Client.HandleRefreshTokenAsync(session);
        Assert.Equal(loginNonce, session.LoginNonce);
        session.ValidUntil = DateTimeOffset.UtcNow;

        app.Issuer.IssueTokens("next-access", "different-nonce");
        await Assert.ThrowsAsync<System.Security.SecurityException>(() => app.Client.HandleRefreshTokenAsync(session));
        app.Issuer.IssueTokens("next-access", loginNonce);
        Assert.Equal("next-access", (await app.Client.HandleRefreshTokenAsync(session)).AccessToken);
    }

    [Fact]
    public async Task RefreshForDifferentSubjectDoesNotReplaceStoredTokensAsync()
    {
        await using var app = new OidcTestClient(settings => settings.NameClaimType = "name");
        await app.StoreSessionAsync(DateTimeOffset.UtcNow.AddMinutes(-1), "original-refresh");
        app.Issuer.IssueTokens("different-access", subject: "bob");
        var session = await app.Storage.GetItemAsync<OidcUserSession>("user_session");
        Assert.Null(session.LoginNonce);

        var error = await Assert.ThrowsAsync<System.Security.SecurityException>(() => app.Client.HandleRefreshTokenAsync(session));

        Assert.Contains("subject", error.Message);
        Assert.Null(session.LoginNonce);
        var saved = await app.Storage.GetItemAsync<OidcUserSession>("user_session");
        Assert.Equal("original-access", saved.AccessToken);
        Assert.Equal("alice", Assert.Single(saved.Claims, c => c.Type == "sub").Value);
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

    [Theory]
    [InlineData("https://issuer.example.test/", "http://localhost:8800/userinfo", 1)]
    [InlineData("http://localhost:8800/", "http://localhost:8800/userinfo", 0)]
    public async Task ProductionMonitorRejectsHttpBeforeSendingTheAccessTokenAsync(string authority, string userInfoEndpoint, int discoveryRequests)
    {
        await using var app = new OidcTestClient(settings => settings.SessionValidationIntervalSeconds = 1,
            environment: "Production", appBase: "http://localhost:8801/", authority: authority);
        app.Issuer.UserInfoEndpoint = userInfoEndpoint;
        var loggedOut = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        app.Authentication.LogoutDetected += (_, _) => loggedOut.TrySetResult();
        await app.StoreSessionAsync(DateTimeOffset.UtcNow.AddHours(1));

        await loggedOut.Task.WaitAsync(TimeSpan.FromSeconds(15));

        Assert.Equal(discoveryRequests, app.Issuer.DiscoveryRequests);
        Assert.Null(app.Issuer.UserInfoAuthorization);
        Assert.Null(await app.Authentication.GetAccessToken());
    }

    [Theory]
    [InlineData("Production", TestIdentityProvider.Authority)]
    [InlineData("Development", "http://localhost:8800/")]
    public async Task ValidationMonitorLogsOutWhenUserInfoRejectsTheCurrentTokenAsync(string environment, string authority)
    {
        await using var app = new OidcTestClient(settings => settings.SessionValidationIntervalSeconds = 1,
            environment: environment, appBase: "http://localhost:8801/", authority: authority);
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
