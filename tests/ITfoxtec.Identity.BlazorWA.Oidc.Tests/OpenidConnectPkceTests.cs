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
        var idToken = app.Issuer.IssueTokens("issued-access", nonce, "issued-refresh");
        await app.Client.LoginCallBackAsync(callback);

        var exchange = Assert.Single(app.Issuer.TokenRequests);
        Assert.Equal("authorization_code", exchange["grant_type"].ToString());
        Assert.Equal("code-1", exchange["code"].ToString());
        Assert.Equal("blazor-client", exchange["client_id"].ToString());
        Assert.Equal(callbackUri, exchange["redirect_uri"].ToString());
        Assert.Equal(savedState.CodeVerifier, exchange["code_verifier"].ToString());
        Assert.Equal("https://api.example.test/", exchange["resource"].ToString());
        Assert.Equal("Bearer issued-access", app.Issuer.UserInfoAuthorization);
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
