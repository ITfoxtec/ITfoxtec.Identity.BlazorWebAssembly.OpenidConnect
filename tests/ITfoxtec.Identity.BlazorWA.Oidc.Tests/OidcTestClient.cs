using System.Collections.Concurrent;
using Blazored.SessionStorage;
using ITfoxtec.Identity.BlazorWebAssembly.OpenidConnect.Models;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.WebAssembly.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.JSInterop;

namespace ITfoxtec.Identity.BlazorWebAssembly.OpenidConnect.Tests;

internal sealed class OidcTestClient : IAsyncDisposable
{
    internal const string StartUri = "https://app.example.test/app/orders";
    private readonly ServiceProvider _services;
    internal TestIdentityProvider Issuer { get; }
    internal TestNavigationManager Navigation { get; }
    internal OpenidConnectPkce Client => _services.GetRequiredService<OpenidConnectPkce>();
    internal OidcAuthenticationStateProvider Authentication =>
        (OidcAuthenticationStateProvider)_services.GetRequiredService<AuthenticationStateProvider>();
    internal ISessionStorageService Storage => _services.GetRequiredService<ISessionStorageService>();
    internal OpenidConnectPkceSettings Settings => _services.GetRequiredService<OpenidConnectPkceSettings>();

    internal OidcTestClient(Action<OpenidConnectPkceSettings> configure = null, string environment = null,
        string appBase = "https://app.example.test/app/", string authority = TestIdentityProvider.Authority)
    {
        Issuer = new TestIdentityProvider(authority);
        Navigation = new TestNavigationManager(appBase);
        var services = new ServiceCollection();
        if (environment != null)
        {
            services.AddSingleton<IWebAssemblyHostEnvironment>(new TestHostEnvironment(environment, appBase));
        }
        services.AddSingleton<NavigationManager>(Navigation);
        services.AddSingleton<IJSRuntime>(new SessionStorageRuntime());
        services.AddSingleton<IHttpClientFactory>(Issuer);
        services.AddOpenidConnectPkce(settings =>
        {
            settings.Authority = authority;
            settings.ClientId = "blazor-client";
            configure?.Invoke(settings);
        });
        _services = services.BuildServiceProvider();
    }

    internal Task StoreSessionAsync(DateTimeOffset validUntil, string refreshToken = null)
    {
        return Storage.SetItemAsync("user_session", new OidcUserSession
        {
            ValidUntil = validUntil,
            Claims = [
                new ClaimValue { Type = "sub", Value = "alice" },
                new ClaimValue { Type = "iss", Value = Settings.Authority },
                new ClaimValue { Type = "aud", Value = Settings.ClientId },
                new ClaimValue { Type = "nonce", Value = "original-nonce" }
            ],
            AuthenticationType = "oidc",
            AccessToken = "original-access",
            IdToken = "original-id",
            RefreshToken = refreshToken,
            SessionState = "session-1",
            OidcDiscoveryUri = Settings.OidcDiscoveryUri,
            ClientId = Settings.ClientId
        }).AsTask();
    }

    public async ValueTask DisposeAsync()
    {
        await _services.DisposeAsync();
        Issuer.Dispose();
    }

    private sealed record TestHostEnvironment(string Environment, string BaseAddress) : IWebAssemblyHostEnvironment;

    internal sealed class TestNavigationManager : NavigationManager
    {
        internal string Destination { get; private set; }
        internal TestNavigationManager(string appBase) => Initialize(appBase, appBase + "orders");

        protected override void NavigateToCore(string uri, bool forceLoad)
        {
            Destination = ToAbsoluteUri(uri).AbsoluteUri;
        }
    }

    private sealed class SessionStorageRuntime : IJSRuntime
    {
        private readonly ConcurrentDictionary<string, string> _items = new();

        [System.Diagnostics.CodeAnalysis.SuppressMessage("Usage", "BL0016", Justification = "The test implementation only accesses an in-memory dictionary.")]
        public ValueTask<T> InvokeAsync<T>(string identifier, object[] args)
            => InvokeAsync<T>(identifier, CancellationToken.None, args);

        public ValueTask<T> InvokeAsync<T>(string identifier, CancellationToken cancellationToken, object[] args)
        {
            var key = (string)args[0];
            switch (identifier)
            {
                case "sessionStorage.setItem":
                    _items[key] = (string)args[1];
                    break;
                case "sessionStorage.getItem":
                    _items.TryGetValue(key, out var value);
                    return ValueTask.FromResult((T)(object)value);
                case "sessionStorage.removeItem":
                    _items.TryRemove(key, out _);
                    break;
                default:
                    throw new NotSupportedException(identifier);
            }
            return ValueTask.FromResult(default(T));
        }
    }
}
