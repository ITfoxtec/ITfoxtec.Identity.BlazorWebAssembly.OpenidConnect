The Client, Server and Shared sample projects target .NET 11. Install the .NET 11 SDK to build and run them.

To run the sample set the BlazorWebAssemblyOidcSample.Server as startup project, or run the following commands from the repository root:

```powershell
dotnet restore ITfoxtec.Identity.BlazorWA.Oidc.sln
dotnet build ITfoxtec.Identity.BlazorWA.Oidc.sln -c Release --no-restore
dotnet run --project samples/BlazorWAOidcSample.Server --no-launch-profile -- --urls https://localhost:44315 --environment Development
```

Login with test user `test1@foxids.com` or `test2@foxids.com` and password `TestAccess!`

In the browser network panel, check that login and refresh each POST directly to the configured token endpoint. HTTPS is required in production. To test HTTP locally, run the Blazor app in `Development` on `localhost` or a loopback IP address and use an HTTP authority on loopback. Its HTTP endpoints must use the same host and port as discovery. UserInfo is called separately when periodic session validation is enabled. A redirect from the token endpoint must fail the exchange.

After upgrading the framework or dependencies, verify login and the OIDC callback, an authorised API call, token refresh after the access token expires, and logout. For cross-domain API testing, configure the API's CORS policy and include its base URI in `IdentitySettings:AuthorizedUris`.
