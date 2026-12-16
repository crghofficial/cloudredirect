using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CloudRedirect.Resources;

namespace CloudRedirect.Services;

/// <summary>
/// DPAPI-based token file I/O.  Compatible with the C++ DLL's dpapi_util.h:
///  - Write: JSON -> DPAPI encrypt (CurrentUser) -> binary file (atomic tmp+rename)
///  - Read:  binary file -> try DPAPI decrypt; if the first byte is '{' treat as
///    legacy plaintext JSON and silently re-encrypt in place.
/// </summary>
internal static class TokenFile
{
    public static string? ReadJson(string path)
    {
        if (!File.Exists(path)) return null;
        var raw = File.ReadAllBytes(path);
        if (raw.Length == 0) return null;

        // Legacy plaintext JSON starts with '{'
        if (raw[0] == (byte)'{')
        {
            var json = Encoding.UTF8.GetString(raw);
            // Silently upgrade to DPAPI
            try { WriteJson(path, json); } catch { /* best-effort */ }
            return json;
        }

        // DPAPI-encrypted blob
        try
        {
            var plain = ProtectedData.Unprotect(raw, null, DataProtectionScope.CurrentUser);
            return Encoding.UTF8.GetString(plain);
        }
        catch
        {
            return null;
        }
    }

    public static void WriteJson(string path, string json)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var plain = Encoding.UTF8.GetBytes(json);
        var blob = ProtectedData.Protect(plain, null, DataProtectionScope.CurrentUser);

        FileUtils.AtomicWriteAllBytes(path, blob);
    }
}

/// <summary>
/// Handles OAuth2 authorization code flow for Google Drive and OneDrive.
/// Opens the user's browser, listens for the callback on localhost, exchanges
/// the auth code for tokens, and saves them in the format the DLL expects.
/// </summary>
public sealed class OAuthService : IDisposable
{
    // Google Drive (clasp credentials — same as hardcoded in the DLL)
    private const string GDriveClientId = // owo what's this?
        "1072944905499-vm2v2i5dvn0a0d2o4ca36i1vge8cvbn0.apps.googleusercontent.com";
    private const string GDriveClientSecret = "v6V3fKV_zWU7iw1DrpO1rknX"; // uwuuu
    private const string GDriveScope = "https://www.googleapis.com/auth/drive.file";
    private const string GDriveAuthUrl = "https://accounts.google.com/o/oauth2/v2/auth";
    private const string GDriveTokenUrl = "https://oauth2.googleapis.com/token";

    // OneDrive (using rclone's public client ID - our Azure AD app has redirect URI issues)
    private const string OneDriveClientId = "b15665d9-eda6-4092-8539-0eec376afd59";
    private const string OneDriveClientSecret = "qtyfaBBYA403=unZUP40~_#";
    private const string OneDriveScope = "Files.ReadWrite offline_access";
    private const string OneDriveAuthUrl =
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize";
    private const string OneDriveTokenUrl =
        "https://login.microsoftonline.com/common/oauth2/v2.0/token";
    private const int OneDrivePort = 53682; // rclone's Azure AD app only has this port registered

    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(30) };
    private HttpListener? _listener;
    private CancellationTokenSource? _cts;
    private string? _oauthState;      // CSRF protection
    private string? _codeVerifier;    // PKCE code verifier
    private string? _currentProvider; // Track current provider for state validation

    public static string DefaultGDriveClientId => GDriveClientId;

    public static bool IsValidCustomGoogleClientId(string? clientId)
    {
        const string suffix = ".apps.googleusercontent.com";
        if (string.IsNullOrEmpty(clientId)) return false;
        if (clientId.Length <= suffix.Length || clientId.Length > 256) return false;
        foreach (char c in clientId)
        {
            if (c <= 0x20 || c >= 0x7f) return false;
        }
        return clientId.EndsWith(suffix, StringComparison.Ordinal);
    }

    public static string ComputeGoogleClientHash(string clientId)
    {
        var digest = SHA1.HashData(Encoding.UTF8.GetBytes(clientId));
        var sb = new StringBuilder(16);
        for (int i = 0; i < 8 && i < digest.Length; i++)
            sb.Append(digest[i].ToString("x2"));
        return sb.ToString();
    }

    public static string MaskGoogleClientId(string clientId)
    {
        if (string.IsNullOrEmpty(clientId) || clientId.Length <= 16)
            return "<custom>";
        return $"{clientId[..8]}...{clientId[^6..]}";
    }

    public static string GetCustomGDriveTokenPath(string configDir, string clientId)
    {
        var hash8 = ComputeGoogleClientHash(clientId)[..8];
        return Path.Combine(configDir, $"google_tokens_custom_{hash8}.json");
    }

    public static bool ParseGoogleOAuthJson(string rawJson, out string clientId, out string clientSecret, out string clientType)
    {
        clientId = "";
        clientSecret = "";
        clientType = "plain";
        if (string.IsNullOrWhiteSpace(rawJson)) return false;

        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return false;

            JsonElement src = root;
            if (root.TryGetProperty("installed", out var installed) && installed.ValueKind == JsonValueKind.Object)
            {
                src = installed;
                clientType = "installed";
            }
            else if (root.TryGetProperty("web", out var web) && web.ValueKind == JsonValueKind.Object)
            {
                src = web;
                clientType = "web";
            }

            if (!src.TryGetProperty("client_id", out var cidProp) || cidProp.ValueKind != JsonValueKind.String)
                return false;
            var cid = cidProp.GetString()?.Trim() ?? "";
            if (!IsValidCustomGoogleClientId(cid)) return false;

            var csec = "";
            if (src.TryGetProperty("client_secret", out var csecProp) && csecProp.ValueKind == JsonValueKind.String)
            {
                csec = csecProp.GetString()?.Trim() ?? "";
                foreach (char c in csec)
                {
                    if (c <= 0x20 || c >= 0x7f) return false;
                }
            }

            clientId = cid;
            clientSecret = csec;
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Run the full OAuth flow for the given provider.
    /// Opens the browser, waits for the callback, exchanges the code, and saves tokens.
    /// </summary>
    public async Task<bool> AuthorizeAsync(
        string provider,
        string tokenPath,
        Action<string> log,
        CancellationToken cancel = default)
    {
        var res = await AuthorizeInternalAsync(provider, tokenPath, null, null, log, cancel);
        return res.Success;
    }

    /// <summary>
    /// Run OAuth for a user-supplied custom Google Desktop OAuth client into an isolated token file,
    /// then perform a read-only Google Drive API check to verify the API is enabled and whether an
    /// existing CloudRedirect folder is visible to this OAuth client.
    /// </summary>
    public Task<CustomGDriveAuthOutcome> AuthorizeCustomGDriveAsync(
        string clientId,
        string clientSecret,
        string tokenPath,
        Action<string> log,
        CancellationToken cancel = default)
    {
        return AuthorizeInternalAsync("gdrive", tokenPath, clientId.Trim(), clientSecret.Trim(), log, cancel);
    }

    private async Task<CustomGDriveAuthOutcome> AuthorizeInternalAsync(
        string provider,
        string tokenPath,
        string? customClientId,
        string? customClientSecret,
        Action<string> log,
        CancellationToken cancel)
    {
        bool isCustomGDrive = provider == "gdrive" && !string.IsNullOrEmpty(customClientId);
        // Track current provider for state validation
        _currentProvider = provider;
        
        // Find an available port and start the listener
        // OneDrive uses fixed port 53682 (rclone's Azure AD app requirement)
        // Google Drive uses dynamic port
        int port = 0;
        string redirectUri;
        _cts = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        _listener = new HttpListener();

        if (provider == "onedrive")
        {
            port = OneDrivePort;
            redirectUri = $"http://localhost:{port}/";
            
            log($"Starting OAuth flow for {provider}...");
            log($"Listening on {redirectUri}");

            _listener.Prefixes.Clear();
            _listener.Prefixes.Add(redirectUri);

            try
            {
                _listener.Start();
            }
            catch (HttpListenerException ex)
            {
                log($"ERROR: Failed to start HTTP listener on port {port}: {ex.Message}");
                log("(Port 53682 may be in use by another application)");
                _listener.Close();
                _listener = null;
                _cts.Dispose();
                _cts = null;
                return new CustomGDriveAuthOutcome(false, false, ex.Message);
            }
        }
        else
        {
            // Google Drive - use dynamic port with /callback path
            for (int attempt = 0; attempt < 5; attempt++)
            {
                port = FindAvailablePort();
                redirectUri = $"http://localhost:{port}/callback";

                log(isCustomGDrive
                    ? "Starting custom Google OAuth flow..."
                    : $"Starting OAuth flow for {provider}...");
                log($"Listening on {redirectUri}");

                _listener.Prefixes.Clear();
                _listener.Prefixes.Add($"http://localhost:{port}/callback/");

                try
                {
                    _listener.Start();
                    break; // success
                }
                catch (HttpListenerException) when (attempt < 4)
                {
                    log($"Port {port} in use, retrying...");
                    _listener.Close();
                    _listener = new HttpListener();
                    continue;
                }
                catch (HttpListenerException ex)
                {
                    log($"ERROR: Failed to start HTTP listener after 5 attempts: {ex.Message}");
                    _listener.Close();
                    _listener = null;
                    _cts.Dispose();
                    _cts = null;
                    return new CustomGDriveAuthOutcome(false, false, ex.Message);
                }
            }
        }

        string redirectUriFinal = provider == "onedrive" 
            ? $"http://localhost:{port}/" 
            : $"http://localhost:{port}/callback";

        // Generate CSRF state and PKCE code verifier
        _oauthState = GenerateRandomString(32);
        _codeVerifier = GenerateRandomString(64);
        string codeChallenge = ComputeCodeChallenge(_codeVerifier);

        string activeGDriveClientId = isCustomGDrive ? customClientId! : GDriveClientId;
        string activeGDriveClientSecret = isCustomGDrive ? (customClientSecret ?? "") : GDriveClientSecret;

        // Build the authorization URL
        string authUrl = provider switch
        {
            "gdrive" => BuildGDriveAuthUrl(activeGDriveClientId, redirectUriFinal, _oauthState, codeChallenge),
            "onedrive" => BuildOneDriveAuthUrl(redirectUriFinal, _oauthState, codeChallenge),
            _ => throw new ArgumentException($"Unknown provider: {provider}")
        };

        // Open browser
        log("Opening browser for authorization...");
        try
        {
            Process.Start(new ProcessStartInfo(authUrl) { UseShellExecute = true })?.Dispose();
        }
        catch (Exception ex)
        {
            log($"ERROR: Could not open browser: {ex.Message}");
            log($"Please manually open: {authUrl}");
        }

        // Wait for the callback
        string? code = null;
        try
        {
            log("Waiting for authorization (complete the sign-in in your browser)...");
            code = await WaitForCallbackAsync(_cts.Token);
        }
        catch (OperationCanceledException)
        {
            log("Authorization cancelled.");
            return new CustomGDriveAuthOutcome(false, false, "Authorization cancelled.");
        }
        catch (Exception ex)
        {
            log($"ERROR: Callback failed: {ex.Message}");
            return new CustomGDriveAuthOutcome(false, false, ex.Message);
        }
        finally
        {
            StopListener();
        }

        if (string.IsNullOrEmpty(code))
        {
            log("ERROR: No authorization code received.");
            return new CustomGDriveAuthOutcome(false, false, "No authorization code received.");
        }

        log("Authorization code received. Exchanging for tokens...");

        // Exchange code for tokens
        TokenResult? tokens;
        try
        {
            tokens = provider switch
            {
                "gdrive" => await ExchangeGDriveCodeAsync(activeGDriveClientId, activeGDriveClientSecret, code, redirectUriFinal, _codeVerifier!, cancel),
                "onedrive" => await ExchangeOneDriveCodeAsync(code, redirectUriFinal, _codeVerifier!, log, cancel),
                _ => null
            };
        }
        catch (Exception ex)
        {
            log($"ERROR: Token exchange failed: {ex.Message}");
            return new CustomGDriveAuthOutcome(false, false, ex.Message);
        }

        if (tokens == null || string.IsNullOrEmpty(tokens.RefreshToken))
        {
            const string msg = "No refresh token received. The authorization may need to be revoked and re-done.";
            log($"ERROR: {msg}");
            return new CustomGDriveAuthOutcome(false, false, msg);
        }

        bool cloudFolderFound = false;
        if (isCustomGDrive)
        {
            log("Verifying Google Drive API access for custom OAuth client...");
            var (apiOk, found, apiError) = await VerifyCustomGDriveAccessAsync(tokens.AccessToken, cancel);
            if (!apiOk)
            {
                log($"ERROR: {apiError}");
                return new CustomGDriveAuthOutcome(false, false, apiError);
            }
            cloudFolderFound = found;
            log(found
                ? "Google Drive API verified (existing CloudRedirect folder found)."
                : "Google Drive API verified (no existing CloudRedirect folder visible to this OAuth client).");
        }

        // Save tokens in the format the DLL expects (DPAPI-encrypted)
        try
        {
            long expiresAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + tokens.ExpiresIn;

            var tokenDict = new Dictionary<string, object>
            {
                ["access_token"] = tokens.AccessToken,
                ["refresh_token"] = tokens.RefreshToken,
                ["expires_at"] = expiresAt
            };
            if (isCustomGDrive)
            {
                tokenDict["oauth_client_hash"] = ComputeGoogleClientHash(activeGDriveClientId);
            }

            string json = JsonSerializer.Serialize(tokenDict, new JsonSerializerOptions
            {
                WriteIndented = true
            });

            await Task.Run(() => TokenFile.WriteJson(tokenPath, json), cancel);
            log($"Tokens saved to: {tokenPath}");
            log($"Access token expires in {tokens.ExpiresIn}s (the DLL will auto-refresh).");
            log("Authentication successful!");
            return new CustomGDriveAuthOutcome(true, cloudFolderFound, "");
        }
        catch (Exception ex)
        {
            log($"ERROR: Failed to save tokens: {ex.Message}");
            return new CustomGDriveAuthOutcome(false, false, ex.Message);
        }
    }

    private async Task<(bool Ok, bool FolderFound, string Error)> VerifyCustomGDriveAccessAsync(
        string accessToken, CancellationToken cancel)
    {
        try
        {
            const string q = "name='CloudRedirect' and mimeType='application/vnd.google-apps.folder' and trashed=false and 'root' in parents";
            var url = $"https://www.googleapis.com/drive/v3/files?q={Uri.EscapeDataString(q)}&fields=files(id)&pageSize=1";
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", accessToken);
            using var resp = await _http.SendAsync(req, cancel);
            var body = await resp.Content.ReadAsStringAsync(cancel);
            if (!resp.IsSuccessStatusCode)
            {
                string detail = "";
                try
                {
                    using var errDoc = JsonDocument.Parse(body);
                    if (errDoc.RootElement.TryGetProperty("error", out var errObj) &&
                        errObj.TryGetProperty("message", out var msgProp))
                        detail = msgProp.GetString() ?? "";
                }
                catch { }
                var msg = $"Google Drive API check failed (HTTP {(int)resp.StatusCode}). Make sure Google Drive API is enabled in your Google Cloud project. Existing sign-in was kept unchanged.";
                if (!string.IsNullOrEmpty(detail)) msg += $" ({detail[..Math.Min(detail.Length, 120)]})";
                return (false, false, msg);
            }

            using var doc = JsonDocument.Parse(body);
            bool found = doc.RootElement.TryGetProperty("files", out var files) &&
                         files.ValueKind == JsonValueKind.Array &&
                         files.GetArrayLength() > 0;
            return (true, found, "");
        }
        catch (Exception ex)
        {
            return (false, false, $"Google Drive API check failed: {ex.Message}");
        }
    }

    /// <summary>
    /// Check if a token file exists and contains a refresh token matching the expected OAuth client.
    /// Returns a status string for display.
    /// </summary>
    public static TokenStatus CheckTokenStatus(string tokenPath, bool expectCustom = false, string? expectedClientHash = null)
    {
        if (string.IsNullOrEmpty(tokenPath) || !File.Exists(tokenPath))
            return new TokenStatus(false, "No token file found");

        try
        {
            var json = TokenFile.ReadJson(tokenPath);
            if (json == null)
                return new TokenStatus(false, "Cannot decrypt token file");

            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            bool hasRefresh = root.TryGetProperty("refresh_token", out var rt)
                              && rt.GetString()?.Length > 0;

            if (!hasRefresh)
                return new TokenStatus(false, "Token file exists but missing refresh token");

            string? tokHash = root.TryGetProperty("oauth_client_hash", out var hProp) &&
                              hProp.ValueKind == JsonValueKind.String
                ? hProp.GetString()
                : null;
            if (expectCustom)
            {
                if (string.IsNullOrEmpty(tokHash) || tokHash != expectedClientHash)
                    return new TokenStatus(false, "Token does not match the active custom OAuth client");
            }
            else if (!string.IsNullOrEmpty(expectedClientHash) &&
                     !string.IsNullOrEmpty(tokHash) &&
                     tokHash != expectedClientHash)
            {
                return new TokenStatus(false, "Token belongs to a custom OAuth client");
            }

            return new TokenStatus(true, expectCustom
                ? $"{S.Get("OAuth_Authenticated")} (Custom OAuth)"
                : S.Get("OAuth_Authenticated"));
        }
        catch (Exception ex)
        {
            return new TokenStatus(false, $"Cannot read token file: {ex.Message}");
        }
    }

    // --- private helpers ---

    private static string BuildGDriveAuthUrl(string clientId, string redirectUri, string state, string codeChallenge)
    {
        return $"{GDriveAuthUrl}" +
               $"?client_id={Uri.EscapeDataString(clientId)}" +
               $"&redirect_uri={Uri.EscapeDataString(redirectUri)}" +
               $"&response_type=code" +
               $"&scope={Uri.EscapeDataString(GDriveScope)}" +
               $"&access_type=offline" +
               $"&prompt=consent" +
               $"&state={Uri.EscapeDataString(state)}" +
               $"&code_challenge={Uri.EscapeDataString(codeChallenge)}" +
               $"&code_challenge_method=S256";
    }

    private static string BuildOneDriveAuthUrl(string redirectUri, string state, string codeChallenge)
    {
        return $"{OneDriveAuthUrl}" +
               $"?client_id={Uri.EscapeDataString(OneDriveClientId)}" +
               $"&redirect_uri={Uri.EscapeDataString(redirectUri)}" +
               $"&response_type=code" +
               $"&scope={Uri.EscapeDataString(OneDriveScope)}" +
               $"&prompt=consent" +
               $"&state={Uri.EscapeDataString(state)}" +
               $"&code_challenge={Uri.EscapeDataString(codeChallenge)}" +
               $"&code_challenge_method=S256";
    }

    private async Task<string?> WaitForCallbackAsync(CancellationToken cancel)
    {
        // Wait up to 5 minutes for the user to complete auth
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(5));
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancel, timeout.Token);

        // Loop to skip non-OAuth requests (browser favicon, preflight, etc.)
        while (true)
        {
            var ctx = await _listener!.GetContextAsync().WaitAsync(linked.Token);
            var query = ctx.Request.QueryString;
            string? code = query["code"];
            string? error = query["error"];
            string? state = query["state"];

            // If this request has neither code nor error nor state, it's not the OAuth
            // callback (e.g. favicon.ico request). Send a minimal response and loop.
            if (string.IsNullOrEmpty(code) && string.IsNullOrEmpty(error) && string.IsNullOrEmpty(state))
            {
                ctx.Response.StatusCode = 204;
                ctx.Response.Close();
                continue;
            }

            // Validate CSRF state parameter
            if (_oauthState != null && state != _oauthState)
            {
                error = "state_mismatch";
                code = null;
            }

        // Send a response to the browser
        string html;
        if (!string.IsNullOrEmpty(code))
        {
            html = $"""
                <html><body style="font-family:Segoe UI,sans-serif;text-align:center;padding:60px;background:#1e1e1e;color:#fff">
                <h1>{System.Net.WebUtility.HtmlEncode(S.Get("OAuth_AuthSuccessTitle"))}</h1>
                <p>{System.Net.WebUtility.HtmlEncode(S.Get("OAuth_AuthSuccessBody"))}</p>
                </body></html>
                """;
        }
        else
        {
            html = $"""
                <html><body style="font-family:Segoe UI,sans-serif;text-align:center;padding:60px;background:#1e1e1e;color:#fff">
                <h1>{System.Net.WebUtility.HtmlEncode(S.Get("OAuth_AuthFailedTitle"))}</h1>
                <p>Error: {System.Net.WebUtility.HtmlEncode(error ?? "unknown")}</p>
                <p>{System.Net.WebUtility.HtmlEncode(S.Get("OAuth_AuthFailedBody"))}</p>
                </body></html>
                """;
        }

        byte[] buf = Encoding.UTF8.GetBytes(html);
        ctx.Response.ContentType = "text/html; charset=utf-8";
        ctx.Response.ContentLength64 = buf.Length;
        await ctx.Response.OutputStream.WriteAsync(buf, linked.Token);
        ctx.Response.Close();

        return code;
        } // end while
    }

    private async Task<TokenResult?> ExchangeGDriveCodeAsync(
        string clientId, string clientSecret,
        string code, string redirectUri, string codeVerifier, CancellationToken cancel)
    {
        var fields = new Dictionary<string, string>
        {
            ["code"] = code,
            ["client_id"] = clientId,
            ["redirect_uri"] = redirectUri,
            ["grant_type"] = "authorization_code",
            ["code_verifier"] = codeVerifier
        };
        if (!string.IsNullOrEmpty(clientSecret))
            fields["client_secret"] = clientSecret;

        var body = new FormUrlEncodedContent(fields);

        var resp = await _http.PostAsync(GDriveTokenUrl, body, cancel);
        var json = await resp.Content.ReadAsStringAsync(cancel);

        if (!resp.IsSuccessStatusCode)
        {
            string errCode = "";
            try
            {
                using var doc = JsonDocument.Parse(json);
                if (doc.RootElement.TryGetProperty("error", out var ep))
                    errCode = ep.GetString() ?? "";
            }
            catch { }
            throw new Exception(string.IsNullOrEmpty(errCode)
                ? $"Token exchange failed (HTTP {(int)resp.StatusCode})"
                : $"Token exchange failed (HTTP {(int)resp.StatusCode}: {errCode})");
        }

        return ParseTokenResponse(json);
    }

    private async Task<TokenResult?> ExchangeOneDriveCodeAsync(
        string code, string redirectUri, string codeVerifier,
        Action<string> log, CancellationToken cancel)
    {
        var fields = new Dictionary<string, string>
        {
            ["code"] = code,
            ["client_id"] = OneDriveClientId,
            ["client_secret"] = OneDriveClientSecret,
            ["redirect_uri"] = redirectUri,
            ["grant_type"] = "authorization_code",
            ["scope"] = OneDriveScope,
            ["code_verifier"] = codeVerifier
        };

        log("OneDrive token exchange: exchanging authorization code...");
        var resp = await _http.PostAsync(OneDriveTokenUrl, new FormUrlEncodedContent(fields), cancel);
        var json = await resp.Content.ReadAsStringAsync(cancel);

        if (resp.IsSuccessStatusCode)
        {
            log("OneDrive token exchange succeeded.");
            return ParseTokenResponse(json);
        }

        log($"OneDrive token exchange failed (HTTP {(int)resp.StatusCode}): {json}");
        throw new Exception($"Token exchange failed (HTTP {(int)resp.StatusCode}): {json}");
    }

    private static TokenResult ParseTokenResponse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        return new TokenResult
        {
            AccessToken = root.TryGetProperty("access_token", out var at) ? at.GetString() ?? "" : "",
            RefreshToken = root.TryGetProperty("refresh_token", out var rt) ? rt.GetString() ?? "" : "",
            ExpiresIn = root.TryGetProperty("expires_in", out var ei) ? ei.GetInt64() : 3600
        };
    }

    private static string GenerateRandomString(int length)
    {
        var bytes = RandomNumberGenerator.GetBytes(length);
        return Convert.ToBase64String(bytes)
            .Replace("+", "-")
            .Replace("/", "_")
            .Replace("=", "")
            .Substring(0, length);
    }

    private static string ComputeCodeChallenge(string codeVerifier)
    {
        var hash = SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier));
        return Convert.ToBase64String(hash)
            .Replace("+", "-")
            .Replace("/", "_")
            .Replace("=", "");
    }

    private static int FindAvailablePort()
    {
        // Use port 0 to let the OS pick an available port.
        // Start and immediately stop — the port is very likely still free
        // for the HttpListener that follows (same-process, localhost only).
        var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        try
        {
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            return port;
        }
        finally
        {
            listener.Stop();
        }
    }

    private void StopListener()
    {
        try { _listener?.Stop(); } catch { }
        try { _listener?.Close(); } catch { }
        _listener = null;
    }

    public void Dispose()
    {
        StopListener();
        _cts?.Dispose();
        _http.Dispose();
    }
}

public record TokenStatus(bool IsAuthenticated, string Message);

public record CustomGDriveAuthOutcome(bool Success, bool CloudFolderFound, string ErrorMessage);

public record TokenResult
{
    public string AccessToken { get; init; } = "";
    public string RefreshToken { get; init; } = "";
    public long ExpiresIn { get; init; }
}
