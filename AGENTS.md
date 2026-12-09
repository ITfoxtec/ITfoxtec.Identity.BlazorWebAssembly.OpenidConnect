# Repository Guidelines

## Project Structure & Module Organization
The solution is anchored by `ITfoxtec.Identity.BlazorWA.Oidc.sln`. Core library code lives in `src/ITfoxtec.Identity.BlazorWA.Oidc`, which exposes the `OpenidConnectPkce` entry point, `AccessTokenMessageHandler`, and Razor helpers such as `OidcRedirectToLogin.razor`. Shared DTOs and helpers sit under `Models/` and `Extensions/`. The `samples/BlazorWAOidcSample.{Client,Server,Shared}` projects provide the canonical integration testbed wired to FoxIDs; use them to validate sign-in, sign-out, and API calls. Static assets and configuration JSON reside under each project’s `wwwroot` folder.

## Build, Test, and Development Commands
Use `dotnet restore ITfoxtec.Identity.BlazorWA.Oidc.sln` before local work. `dotnet build ITfoxtec.Identity.BlazorWA.Oidc.sln -c Release` validates the multi-target library and sample apps. Run the interactive sample via `dotnet run --project samples/BlazorWAOidcSample.Server` and a second terminal for `samples/BlazorWAOidcSample.Client` to complete the OIDC loop. When you add unit tests, place them in a `*.Tests` project and execute `dotnet test ITfoxtec.Identity.BlazorWA.Oidc.sln`. `dotnet pack src/ITfoxtec.Identity.BlazorWA.Oidc/ITfoxtec.Identity.BlazorWA.Oidc.csproj` produces a NuGet package aligned with release builds.

## Coding Style & Naming Conventions
Follow .NET conventions: four-space indentation, braces on new lines, `PascalCase` types/methods, `camelCase` locals, and `_camelCase` private fields. Keep async APIs suffixed `Async` and prefer expression-bodied members only for trivial getters. Configuration objects mirror the `IdentitySettings` section, so stick with strongly typed options instead of raw dictionaries. Run `dotnet format` before submitting and ensure public APIs remain XML-documented.

Prefer constructor injection for service dependencies. Put new enums in their own files. Keep shared parameters in the same relative order across related methods. Use implementation comments to explain non-obvious protocol or compatibility constraints.

Trace the login, refresh and session-check callers before changing a shared method. Make the smallest change that meets the requirement. Preserve public signatures, exception behaviour and sessions saved by earlier versions unless the fix requires a change.

Keep browser-specific OIDC handling in this client. Reuse existing protocol constants and helpers. Keep validation free of side effects and save session changes only after validation succeeds. Read older session formats where the session is mapped. Use language features supported by every library target and follow the namespace style of the file being edited.

## Testing Guidelines

Maintain at least **75% automated line coverage** for `src/ITfoxtec.Identity.BlazorWA.Oidc`. Run `dotnet test tests/ITfoxtec.Identity.BlazorWA.Oidc.Tests -c Release` to check the threshold on .NET 11. Coverlet measures the library assembly, fails the test run below 75% and writes a Cobertura report to `tests/ITfoxtec.Identity.BlazorWA.Oidc.Tests/TestResults/Release/coverage.cobertura.xml`.

Prioritise login and callback validation, token refresh and expiry, bearer token destinations, and logout. Cover successful flows and failure cases that could leave a session authenticated or send a token to the wrong destination. Use xUnit, name files `<Feature>Tests.cs`, and isolate browser storage and network calls so the suite runs offline. For rejected exchanges, assert which requests were sent and what remains in storage. Keep test doubles faithful to the protocol. Use the sample apps for manual browser checks and document new manual steps in `samples/README.md`.

## Security & Configuration Tips
Do not commit real `IdentitySettings` secrets; rely on user secrets or environment variables. Keep trusted URIs inside `AuthorizedUris`, validate callback URLs, and ensure new dependencies do not reintroduce JavaScript-based token handling. Review sample configurations whenever you change scopes or FoxIDs endpoints.

## Release / NuGet
- Releases are published through `.github/workflows/release-nuget.yml` when a GitHub Release is published.
- The GitHub release must target `main`; make sure `main` contains the release commit before publishing.
- The GitHub release tag must match `<Version>` in `src/ITfoxtec.Identity.BlazorWA.Oidc/ITfoxtec.Identity.BlazorWA.Oidc.csproj` exactly.
- `<AssemblyVersion>` and `<FileVersion>` must match `<Version>`.
- GitHub prerelease status must match the NuGet version: prereleases require a SemVer suffix such as `1.9.3-beta.1`; stable releases must not have a suffix.
- NuGet publishing uses Trusted Publishing through `NuGet/login@v1`; do not add a long-lived NuGet API key.
- The GitHub Actions secret `NUGET_USER` must contain the NuGet package owner name.
- NuGet packages cannot be overwritten. If a version has been published, bump the package version before preparing another release.
