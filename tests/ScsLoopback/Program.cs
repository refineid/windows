// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

// Supply the directory containing the matching native RefineID settings DLL.
// Trust is scoped to the test client. No Windows certificate store changes.
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using RefineID;

const int ChallengeNonceBytes = 64;

var checkReader = args switch
{
    [_] => false,
    [_, "--reader"] => true,
    _ => throw new ArgumentException("Expected a native build directory and optional --reader."),
};
NativeLibrary.SetDllImportResolver(
    typeof(ScsNative).Assembly,
    (name, _, _) =>
        name == "refineid_settings_ffi"
            ? NativeLibrary.Load(Path.GetFullPath(Path.Join(args[0], name + ".dll")))
            : 0
);

var keyName = "RefineID.SCS.Test." + Guid.NewGuid().ToString("N");
using CngKey key = ScsIdentity.CreateKey(keyName, out var issuerCertificate);
try
{
    using var authority = issuerCertificate;
    string expected = authority.GetCertHashString(HashAlgorithmName.SHA256);
    if (
        ScsIdentity.RemovalFingerprint(key, null) != expected
        || ScsIdentity.RemovalFingerprint(null, expected) != expected
    )
    {
        throw new InvalidDataException("Lost removal identity");
    }
    using (var abandoned = new CancellationTokenSource())
    {
        await ScsHost.WatchClientAsync(Stream.Null, abandoned);
        if (!abandoned.IsCancellationRequested)
        {
            throw new InvalidDataException("Consent survived connection close");
        }
    }
    try
    {
        _ = ScsIdentity.RemovalFingerprint(key, "different");
        throw new InvalidDataException("Conflicting identity accepted");
    }
    catch (CryptographicException) { }
    var endPoint = new IPEndPoint(IPAddress.Loopback, ScsNative.Port());
    var prompts = 0;
    ScsRequest? lastPrompt = null;
    var handler = new SocketsHttpHandler { UseProxy = false };
    handler.SslOptions.CertificateChainPolicy = new X509ChainPolicy
    {
        TrustMode = X509ChainTrustMode.CustomRootTrust,
        CustomTrustStore = { authority },
        RevocationMode = X509RevocationMode.NoCheck,
        DisableCertificateDownloads = true,
    };
    using var client = new HttpClient(handler) { BaseAddress = new Uri($"https://{endPoint}/") };
    client.DefaultRequestHeaders.Add("Origin", "https://example.test");
    X509Certificate2 Identity()
    {
        using var reopened = CngKey.Open(keyName);
        if (reopened.ExportPolicy != CngExportPolicies.None)
        {
            throw new CryptographicException();
        }
        using var issuer = ScsIdentity.Authority(reopened);
        if (!issuer.Equals(authority))
        {
            throw new CryptographicException();
        }
        return ScsIdentity.ServerCertificate(reopened, issuer);
    }
    Task<byte[]?> Refuse(ScsRequest request, CancellationToken token)
    {
        Volatile.Write(ref lastPrompt, request);
        Interlocked.Increment(ref prompts);
        return Task.FromResult<byte[]?>(null);
    }

    async Task CheckRole(PinSlot slot, ScsOperation operation, string usage)
    {
        const string origin = "https://example.test";
        var sample =
            slot == PinSlot.Pin1
                ? origin
                    + ";"
                    + Convert.ToHexString(RandomNumberGenerator.GetBytes(ChallengeNonceBytes))
                : "Local SCS cancellation test";
        var request = new
        {
            contentType = "data",
            content = Convert.ToBase64String(Encoding.UTF8.GetBytes(sample)),
            hashAlgorithm = "SHA256",
            selector = new { keyusages = new[] { usage } },
        };
        var before = Volatile.Read(ref prompts);
        using var data = new StringContent(
            JsonSerializer.Serialize(request),
            Encoding.UTF8,
            new MediaTypeHeaderValue("application/json")
        );
        using var response = await client.PostAsync("sign", data);
        using var reply = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var result = reply.RootElement;
        if (
            Volatile.Read(ref prompts) != before + 1
            || Volatile.Read(ref lastPrompt) is not { } prompt
            || prompt.Origin != origin
            || prompt.PinSlot != slot
            || prompt.Operation != operation
            || result.GetProperty("reasonCode").GetInt32() != (int)HttpStatusCode.Unauthorized
            || result.TryGetProperty("signature", out _)
            || result.TryGetProperty("chain", out _)
        )
        {
            throw new InvalidDataException($"Unexpected SCS selection or refusal for {slot}");
        }
    }

    await using (ScsHost host = ScsHost.Start(Identity, Refuse, null, () => 0))
    {
        try
        {
            using var competing = ScsHost.ClaimIdentity();
            throw new InvalidOperationException("Second instance can remove a live identity");
        }
        catch (SocketException error)
            when (error.SocketErrorCode == SocketError.AddressAlreadyInUse) { }
        var version = await client.GetStringAsync("version");
        if (!version.Contains("1.3", StringComparison.Ordinal))
        {
            throw new InvalidDataException("SCS version");
        }
        using var preflight = new HttpRequestMessage(HttpMethod.Options, "sign");
        using var options = await client.SendAsync(preflight);
        if (
            !options.IsSuccessStatusCode
            || options.Headers.GetValues("Access-Control-Allow-Origin").Single()
                != "https://example.test"
        )
        {
            throw new InvalidDataException("SCS preflight");
        }
        var challenge =
            "https://different.test;"
            + Convert.ToHexString(RandomNumberGenerator.GetBytes(ChallengeNonceBytes));
        var json = JsonSerializer.Serialize(
            new
            {
                contentType = "data",
                content = Convert.ToBase64String(Encoding.UTF8.GetBytes(challenge)),
            }
        );
        using var data = new StringContent(
            json,
            Encoding.UTF8,
            new MediaTypeHeaderValue("application/json")
        );
        using var response = await client.PostAsync("sign", data);
        using var reply = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        if (
            reply.RootElement.GetProperty("reasonCode").GetInt32() != (int)HttpStatusCode.Forbidden
            || prompts != 0
        )
        {
            throw new InvalidDataException("Origin rejection");
        }
        if (checkReader)
        {
            await CheckRole(PinSlot.Pin1, ScsOperation.Authenticate, "digitalSignature");
            await CheckRole(PinSlot.Pin2, ScsOperation.Sign, "nonRepudiation");
            Console.WriteLine(
                "Both local PIN roles reached consent and declined without a signature."
            );
        }
        try
        {
            await using var duplicate = ScsHost.Start(Identity, Refuse, null, () => 0);
            throw new InvalidOperationException("Duplicate listener");
        }
        catch (SocketException) { }
        using var slow = new TcpClient();
        await slow.ConnectAsync(endPoint);
        if (!(await client.GetStringAsync("version")).Contains("1.3", StringComparison.Ordinal))
        {
            throw new InvalidDataException("Concurrent discovery");
        }
    }
    using var stopped = new TcpClient();
    try
    {
        await stopped.ConnectAsync(endPoint);
        throw new InvalidOperationException("Port still listening");
    }
    catch (SocketException error) when (error.SocketErrorCode == SocketError.ConnectionRefused) { }
    await using var restarted = ScsHost.Start(Identity, Refuse, null, () => 0);
    _ = await client.GetStringAsync("version");
    Console.WriteLine(
        "Passed TLS, discovery, preflight, origin mismatch, exclusive bind, concurrency, stop and restart."
    );
}
finally
{
    key.Delete();
}
