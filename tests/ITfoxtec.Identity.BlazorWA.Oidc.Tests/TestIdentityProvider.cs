using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.Tokens;

namespace ITfoxtec.Identity.BlazorWebAssembly.OpenidConnect.Tests;

internal sealed class TestIdentityProvider : HttpMessageHandler, IHttpClientFactory
{
    internal const string Authority = "https://issuer.example.test/";
    private readonly RSA _signingKey = RSA.Create(2048);
    internal List<Dictionary<string, StringValues>> TokenRequests { get; } = [];
    internal object TokenResponse { get; set; }
    internal HttpStatusCode TokenStatus { get; set; } = HttpStatusCode.OK;
    internal HttpStatusCode UserInfoStatus { get; set; } = HttpStatusCode.OK;
    internal string UserInfoAuthorization { get; private set; }

    public HttpClient CreateClient(string name) => new(this, disposeHandler: false);

    internal string IssueTokens(string accessToken, string nonce = null, string refreshToken = null, string subject = "alice")
    {
        var accessTokenHash = SHA256.HashData(Encoding.ASCII.GetBytes(accessToken));
        var claims = new List<Claim>
        {
            new("sub", subject),
            new("role", "reader"),
            new("at_hash", Base64UrlEncoder.Encode(accessTokenHash[..16]))
        };
        if (nonce != null)
        {
            claims.Add(new Claim("nonce", nonce));
        }

        var token = new JwtSecurityToken(Authority, "blazor-client", claims,
            expires: DateTime.UtcNow.AddHours(1),
            signingCredentials: new SigningCredentials(new RsaSecurityKey(_signingKey), SecurityAlgorithms.RsaSha256));
        var idToken = new JwtSecurityTokenHandler().WriteToken(token);
        TokenResponse = new { access_token = accessToken, id_token = idToken, refresh_token = refreshToken, token_type = "Bearer", expires_in = 3600 };
        return idToken;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.Method == HttpMethod.Get && request.RequestUri.AbsoluteUri == Authority + ".well-known/openid-configuration")
        {
            return Json(HttpStatusCode.OK, new
            {
                issuer = Authority,
                authorization_endpoint = Authority + "authorize",
                token_endpoint = Authority + "token",
                userinfo_endpoint = Authority + "userinfo",
                end_session_endpoint = Authority + "logout"
            });
        }
        if (request.Method == HttpMethod.Post && request.RequestUri.AbsoluteUri == Authority + "token")
        {
            TokenRequests.Add(QueryHelpers.ParseQuery(await request.Content.ReadAsStringAsync(cancellationToken)));
            return Json(TokenStatus, TokenResponse ?? throw new InvalidOperationException("Unexpected token request."));
        }
        if (request.Method == HttpMethod.Get && request.RequestUri.AbsoluteUri == Authority + "userinfo")
        {
            UserInfoAuthorization = request.Headers.Authorization?.ToString();
            return Json(UserInfoStatus, new { sub = "alice" });
        }
        throw new InvalidOperationException($"Unexpected {request.Method} request to {request.RequestUri}.");
    }

    private static HttpResponseMessage Json(HttpStatusCode status, object body)
        => new(status) { Content = JsonContent.Create(body) };

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _signingKey.Dispose();
        }
        base.Dispose(disposing);
    }
}
