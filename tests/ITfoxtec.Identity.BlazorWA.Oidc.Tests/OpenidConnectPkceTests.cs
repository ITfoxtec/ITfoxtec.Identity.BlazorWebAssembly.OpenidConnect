using System.Net;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.Tokens;

namespace ITfoxtec.Identity.BlazorWebAssembly.OpenidConnect.Tests;

public class OpenidConnectPkceTests
{
    [Theory]
    [InlineData("query", "?")]
    [InlineData("fragment", "#")]
    public async Task LoginBindsTheCodeExchangeToTheRequestAndCreatesASessionAsync(string mode, string separator)
    {
        await using var app = new OidcTestClient(settings =>
        {
            settings.ResponseMode = mode;
            settings.Scope = "openid profile offline_access";
            settings.Resources = ["https://api.example.test/"];
        });
        await app.Client.LoginAsync(loginHint: "alice", uiLocales: "da en", prompt: "login", acrValues: "mfa");

        var redirect = new Uri(app.Navigation.Destination);
        Assert.Equal(TestIdentityProvider.Authority + "authorize", redirect.GetLeftPart(UriPartial.Path));
        var query = QueryHelpers.ParseQuery(redirect.Query);
        var state = query["state"].ToString();
        var nonce = query["nonce"].ToString();
        Assert.False(string.IsNullOrWhiteSpace(state));
        Assert.False(string.IsNullOrWhiteSpace(nonce));
        Assert.Equal("code", query["response_type"].ToString());
        Assert.Equal(mode, query["response_mode"].ToString());
        Assert.Equal("blazor-client", query["client_id"].ToString());
        Assert.Equal("openid profile offline_access", query["scope"].ToString());
        Assert.Equal("https://api.example.test/", query["resource"].ToString());
        Assert.Equal("alice", query["login_hint"].ToString());
        Assert.Equal("da en", query["ui_locales"].ToString());
        Assert.Equal("login", query["prompt"].ToString());
        Assert.Equal("mfa", query["acr_values"].ToString());
        Assert.Equal("S256", query["code_challenge_method"].ToString());

        var savedState = await app.Storage.GetItemAsync<OpenidConnectPkceState>(state);
        var challenge = SHA256.HashData(Encoding.ASCII.GetBytes(savedState.CodeVerifier));
        Assert.Equal(Base64UrlEncoder.Encode(challenge), query["code_challenge"].ToString());
        Assert.False(query.ContainsKey("code_verifier"));
        var callbackUri = query["redirect_uri"].ToString();
        Assert.Equal("https://app.example.test/app/authentication/login_callback", callbackUri);
        var callback = $"{callbackUri}{separator}code=code-1&state={state}&session_state=session-1";
        var idToken = app.Issuer.IssueTokens("issued-access", nonce, "issued-refresh", configurePayload: payload => payload.Remove("at_hash"));
        await app.Client.LoginCallBackAsync(callback);

        var exchange = Assert.Single(app.Issuer.TokenRequests);
        Assert.Equal("authorization_code", exchange["grant_type"].ToString());
        Assert.Equal("code-1", exchange["code"].ToString());
        Assert.Equal("blazor-client", exchange["client_id"].ToString());
        Assert.Equal(callbackUri, exchange["redirect_uri"].ToString());
        Assert.Equal(savedState.CodeVerifier, exchange["code_verifier"].ToString());
        Assert.Equal("https://api.example.test/", exchange["resource"].ToString());
        Assert.Null(app.Issuer.UserInfoAuthorization);
        Assert.Equal("issued-access", await app.Authentication.GetAccessToken());
        Assert.Equal(idToken, await app.Authentication.GetIdToken());
        var principal = (await app.Authentication.GetAuthenticationStateAsync()).User;
        Assert.True(principal.Identity.IsAuthenticated);
        Assert.Equal("alice", principal.Identity.Name);
        Assert.True(principal.IsInRole("reader"));
        Assert.Equal(OidcTestClient.StartUri, app.Navigation.Destination);
        Assert.Null(await app.Storage.GetItemAsync<OpenidConnectPkceState>(state));

        await app.Client.LoginCallBackAsync(callback);
        Assert.Single(app.Issuer.TokenRequests);
    }

    [Fact]
    public async Task LoginAndRefreshAcceptTheClientAmongSeveralAudiencesAsync()
    {
        await using var app = new OidcTestClient(settings => settings.ClientId = null);
        app.Issuer.Issuer = TestIdentityProvider.Authority + "tenant/";
        var settings = new OpenidConnectPkceSettings { Authority = TestIdentityProvider.Authority, ClientId = "blazor-client" };
        await app.Client.LoginAsync(settings);
        var query = QueryHelpers.ParseQuery(new Uri(app.Navigation.Destination).Query);
        app.Issuer.IssueTokens("login-access", query["nonce"], "refresh-1",
            configurePayload: payload => payload["aud"] = new[] { "other-audience", settings.ClientId }, signIdToken: false);

        await app.Client.LoginCallBackAsync($"{query["redirect_uri"]}?code=code-1&state={query["state"]}");
        var session = await app.Storage.GetItemAsync<OidcUserSession>("user_session");
        Assert.Equal("login-access", session.AccessToken);

        session.ValidUntil = DateTimeOffset.UtcNow;
        app.Issuer.IssueTokens("renewed-access",
            configurePayload: payload => payload["aud"] = new[] { settings.ClientId, "other-audience" }, signIdToken: false);
        Assert.Equal("renewed-access", (await app.Client.HandleRefreshTokenAsync(session)).AccessToken);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task MissingClientIdIsRejectedBeforeLoginAsync(string clientId)
    {
        await using var app = new OidcTestClient(settings => settings.ClientId = clientId);

        var error = await Assert.ThrowsAsync<SecurityException>(() => app.Client.LoginAsync());

        Assert.Equal(nameof(OpenidConnectPkceSettings.ClientId), Assert.IsType<ArgumentException>(error.InnerException).ParamName);
        Assert.Equal(0, app.Issuer.DiscoveryRequests);
        Assert.Null(app.Navigation.Destination);
    }

    [Theory]
    [InlineData("iss", "https://other.example.test/", "Invalid ID token issuer.")]
    [InlineData("aud", "another-client", "ID token audience or authorized party does not match the client ID.")]
    [InlineData("aud", "BLAZOR-CLIENT", "ID token audience or authorized party does not match the client ID.")]
    [InlineData("azp", "another-client", "ID token audience or authorized party does not match the client ID.")]
    [InlineData("exp", 1L, "Invalid ID token lifetime.")]
    [InlineData("iat", null, "Invalid ID token lifetime.")]
    [InlineData("sub", null, "Invalid ID token subject.")]
    public async Task InvalidIdTokenClaimDoesNotCreateSessionAsync(string claim, object value, string expectedMessage)
    {
        await using var app = new OidcTestClient();
        await app.Client.LoginAsync();
        var query = QueryHelpers.ParseQuery(new Uri(app.Navigation.Destination).Query);
        app.Issuer.IssueTokens("issued-access", query["nonce"], configurePayload: payload =>
        {
            if (value == null)
            {
                payload.Remove(claim);
            }
            else
            {
                payload[claim] = value;
            }
        });

        var error = await Assert.ThrowsAsync<SecurityException>(() =>
            app.Client.LoginCallBackAsync($"{query["redirect_uri"]}?code=code-1&state={query["state"]}"));

        Assert.Equal(expectedMessage, Assert.IsType<SecurityException>(error.InnerException).Message);
        Assert.Null(await app.Storage.GetItemAsync<OidcUserSession>("user_session"));
        Assert.Null(app.Issuer.UserInfoAuthorization);
    }

    [Theory]
    [InlineData("http://localhost:8800/")]
    [InlineData("http://127.0.0.1:8800/")]
    [InlineData("http://[::1]:8800/")]
    public async Task LocalDevelopmentAcceptsLoginAndRefreshOverHttpAsync(string authority)
    {
        await using var app = new OidcTestClient(environment: "Development", appBase: "http://localhost:8801/", authority: authority);
        await app.Client.LoginAsync();
        var query = QueryHelpers.ParseQuery(new Uri(app.Navigation.Destination).Query);
        app.Issuer.IssueTokens("login-access", query["nonce"], "refresh-1");

        await app.Client.LoginCallBackAsync($"{query["redirect_uri"]}?code=code-1&state={query["state"]}");
        Assert.Equal("login-access", await app.Authentication.GetAccessToken());
        var session = await app.Storage.GetItemAsync<OidcUserSession>("user_session");
        session.ValidUntil = DateTimeOffset.UtcNow;
        app.Issuer.IssueTokens("renewed-access", configurePayload: payload => payload["at_hash"] = "different-hash");

        Assert.Equal("renewed-access", (await app.Client.HandleRefreshTokenAsync(session)).AccessToken);
        Assert.Equal(2, app.Issuer.TokenRequests.Count);
    }

    [Theory]
    [InlineData("Production", "http://localhost:8801/", "http://localhost:8800/")]
    [InlineData("Staging", "http://localhost:8801/", "http://localhost:8800/")]
    [InlineData(null, "http://localhost:8801/", "http://localhost:8800/")]
    [InlineData("Development", "https://app.example.test/", "http://localhost:8800/")]
    [InlineData("Development", "http://localhost:8801/", "http://localhost.example.test/")]
    public async Task HttpOutsideLocalDevelopmentIsRejectedBeforeDiscoveryAsync(string environment, string appBase, string authority)
    {
        await using var app = new OidcTestClient(environment: environment, appBase: appBase, authority: authority);

        var error = await Assert.ThrowsAsync<SecurityException>(() => app.Client.LoginAsync());

        Assert.Contains("HTTPS", error.GetBaseException().Message);
        Assert.Equal(0, app.Issuer.DiscoveryRequests);
        Assert.Null(app.Navigation.Destination);
    }

    [Theory]
    [InlineData("https://issuer.example.test/", "http://localhost:8800/", false)]
    [InlineData("http://localhost:8800/", "http://localhost:9999/", false)]
    [InlineData("http://localhost:8800/", "http://issuer.example.test/", true)]
    public async Task RefreshRejectsHttpMetadataOutsideTheDiscoveryOriginAsync(string authority, string otherOrigin, bool changeIssuer)
    {
        await using var app = new OidcTestClient(environment: "Development", appBase: "http://localhost:8801/", authority: authority);
        if (changeIssuer)
        {
            app.Issuer.Issuer = otherOrigin;
        }
        else
        {
            app.Issuer.TokenEndpoint = otherOrigin + "token";
        }
        await app.StoreSessionAsync(DateTimeOffset.UtcNow, "refresh-1");

        var error = await Assert.ThrowsAsync<SecurityException>(() => app.Authentication.GetAccessToken());

        Assert.Contains("HTTPS", error.Message);
        Assert.Empty(app.Issuer.TokenRequests);
    }

    [Fact]
    public async Task InvalidSessionStateIsRejectedBeforeExchangingTheCodeAsync()
    {
        await using var app = new OidcTestClient();
        await app.Client.LoginAsync();
        var query = QueryHelpers.ParseQuery(new Uri(app.Navigation.Destination).Query);
        var sessionState = new string('x', IdentityConstants.MessageLength.SessionStatedMax + 1);
        var callback = $"{query["redirect_uri"]}?code=code-1&state={query["state"]}&session_state={sessionState}";

        await Assert.ThrowsAsync<SecurityException>(() => app.Client.LoginCallBackAsync(callback));

        Assert.Empty(app.Issuer.TokenRequests);
        Assert.Null(await app.Storage.GetItemAsync<OidcUserSession>("user_session"));
    }

    [Fact]
    public async Task InsecureTokenEndpointIsRejectedBeforeSendingTheCodeAsync()
    {
        await using var app = new OidcTestClient();
        app.Issuer.TokenEndpoint = "http://issuer.example.test/token";
        await app.Client.LoginAsync();
        var query = QueryHelpers.ParseQuery(new Uri(app.Navigation.Destination).Query);

        var error = await Assert.ThrowsAsync<SecurityException>(() =>
            app.Client.LoginCallBackAsync($"{query["redirect_uri"]}?code=code-1&state={query["state"]}"));

        Assert.Contains("HTTPS", Assert.IsType<SecurityException>(error.InnerException).Message);
        Assert.Empty(app.Issuer.TokenRequests);
        Assert.Null(await app.Storage.GetItemAsync<OidcUserSession>("user_session"));
    }

    [Fact]
    public async Task UnsupportedResponseModeFailsBeforeRedirectAsync()
    {
        await using var app = new OidcTestClient(settings => settings.ResponseMode = "form_post");
        var error = await Assert.ThrowsAsync<SecurityException>(() => app.Client.LoginAsync());
        Assert.IsType<NotSupportedException>(error.InnerException);
        Assert.Null(app.Navigation.Destination);
    }

    [Theory]
    [InlineData("")]
    [InlineData("?code=code-1")]
    [InlineData("#error=access_denied&state=unused")]
    public async Task IncompleteOrDeniedLoginNeverExchangesCodeAsync(string response)
    {
        await using var app = new OidcTestClient();
        await Assert.ThrowsAsync<SecurityException>(() => app.Client.LoginCallBackAsync(OidcTestClient.StartUri + response));
        Assert.Empty(app.Issuer.TokenRequests);
        Assert.False((await app.Authentication.GetAuthenticationStateAsync()).User.Identity.IsAuthenticated);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RejectedTokenExchangeOrMismatchedNonceCannotCreateSessionAsync(bool rejectCode)
    {
        await using var app = new OidcTestClient();
        await app.Client.LoginAsync();
        var query = QueryHelpers.ParseQuery(new Uri(app.Navigation.Destination).Query);
        if (rejectCode)
        {
            app.Issuer.TokenStatus = HttpStatusCode.BadRequest;
            app.Issuer.TokenResponse = new { error = "invalid_grant" };
        }
        else
        {
            app.Issuer.IssueTokens("issued-access", "different-nonce");
        }
        var callback = $"{query["redirect_uri"]}#code=code-1&state={query["state"]}";
        var error = await Assert.ThrowsAsync<SecurityException>(() => app.Client.LoginCallBackAsync(callback));
        Assert.Contains(rejectCode ? "invalid_grant" : "nonce", error.InnerException.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Single(app.Issuer.TokenRequests);
        Assert.Null(await app.Authentication.GetAccessToken());
        Assert.Null(await app.Storage.GetItemAsync<OpenidConnectPkceState>(query["state"].ToString()));
    }

    [Fact]
    public async Task LogoutClearsSessionOnlyForMatchingStateAndReturnsToStartingPageAsync()
    {
        await using var app = new OidcTestClient();
        await app.StoreSessionAsync(DateTimeOffset.UtcNow.AddHours(1));
        await app.Client.LogoutAsync();

        var logout = new Uri(app.Navigation.Destination);
        Assert.Equal(TestIdentityProvider.Authority + "logout", logout.GetLeftPart(UriPartial.Path));
        var query = QueryHelpers.ParseQuery(logout.Query);
        Assert.Equal("original-id", query["id_token_hint"].ToString());
        var callbackUri = query["post_logout_redirect_uri"].ToString();
        Assert.Equal("https://app.example.test/app/authentication/logout_callback", callbackUri);

        await app.Client.LogoutCallBackAsync(callbackUri + "?state=unknown");
        Assert.Equal("original-access", await app.Authentication.GetAccessToken());
        await app.Client.LogoutCallBackAsync($"{callbackUri}?state={query["state"]}");
        Assert.Null(await app.Authentication.GetAccessToken());
        Assert.False((await app.Authentication.GetAuthenticationStateAsync()).User.Identity.IsAuthenticated);
        Assert.Equal(OidcTestClient.StartUri, app.Navigation.Destination);
        Assert.Null(await app.Storage.GetItemAsync<OpenidConnectPkceState>(query["state"].ToString()));
    }
}
