using ITfoxtec.Identity.BlazorWebAssembly.OpenidConnect.Models;
using System;
using System.Collections.Generic;

namespace ITfoxtec.Identity.BlazorWebAssembly.OpenidConnect
{
    public class OidcUserSession
    {
        public DateTimeOffset ValidUntil { get; set; }
        public List<ClaimValue> Claims { get; set; }
        public string AuthenticationType { get; set; }
        /// <summary>The nonce sent at login. Null for sessions saved by versions that did not persist it separately.</summary>
        public string LoginNonce { get; set; }
        public string IdToken { get; set; }
        public string AccessToken { get; set; }
        public string RefreshToken { get; set; }
        public string SessionState { get; set; }
        public string OidcDiscoveryUri { get; set; }
        public string ClientId { get; set; }
    }
}
