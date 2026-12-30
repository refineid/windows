// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
namespace BrowserTls;

using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

internal static class Controls
{
    private static X509Certificate2 LoadUserKey(X509Certificate2 ephemeral)
    {
        var archive = ephemeral.Export(X509ContentType.Pkcs12);
        try
        {
            return X509CertificateLoader.LoadPkcs12(archive, null, X509KeyStorageFlags.UserKeySet);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(archive);
        }
    }

    internal static async Task RunAsync(X509Certificate2 server, Protocol protocol)
    {
        var trial = new Trial(Mode.Keep, Warmup.ServerOnly);
        var warm = trial.HandshakeStarted();
        var speculative = trial.HandshakeStarted();
        trial.Observe(Phase.Warm, "first", Peer.Anonymous, warm);
        if (
            warm.RequestCertificate
            || !trial.HandshakeStarted().RequestCertificate
            || trial.Observe(Phase.Probe, "second", Peer.Anonymous, speculative)?.Link
                != Link.Preconnected
        )
            throw new InvalidOperationException("Speculative connection misclassified.");
        using var key = RSA.Create();
        var request = new CertificateRequest(
            "CN=DVV TEST Certificates - G5R",
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true)
        );
        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.2") }, false)
        );
        var now = DateTimeOffset.UtcNow;
        const int CertificateLifetimeMinutes = 10;
        using var ephemeral = request.CreateSelfSigned(
            now.AddMinutes(-1),
            now.AddMinutes(CertificateLifetimeMinutes)
        );
        // Schannel needs a named user key. The loader releases it on disposal.
        using var client = LoadUserKey(ephemeral);
        var selected = TestCard.Select([client]);
        if (selected.Matches(server))
            throw new InvalidOperationException("The unrelated leaf was accepted.");

        foreach (var warmup in Enum.GetValues<Warmup>())
            await CheckAsync(selected, server, client, warmup, protocol);
        Console.WriteLine("All control observations passed.");
    }

    private static async Task CheckAsync(
        TestCard selected,
        X509Certificate2 server,
        X509Certificate2 client,
        Warmup warmup,
        Protocol protocol
    )
    {
        Console.WriteLine(warmup);
        await using var lab = new Lab(selected, server, warmup, protocol);
        await lab.StartAsync([Browser.Control]);
        var origin = lab.Page(Browser.Control).GetLeftPart(UriPartial.Authority);
        HttpClient Connect(bool present)
        {
            var tls = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, peer, _, _) =>
                    peer is not null
                    && peer.GetCertHashString(HashAlgorithmName.SHA256)
                        == server.GetCertHashString(HashAlgorithmName.SHA256),
                ClientCertificates = present ? [client] : [],
            };
            var http = new HttpClient(
                new SocketsHttpHandler { SslOptions = tls, UseProxy = false }
            );
            http.DefaultRequestHeaders.Add("Origin", origin);
            return http;
        }

        using var empty = Connect(false);
        using var inserted = Connect(true);
        var before = warmup == Warmup.ServerOnly ? inserted : empty;
        foreach (var mode in Enum.GetValues<Mode>())
        {
            var url = lab.Endpoint(Browser.Control, mode);
            async Task Expect(HttpClient http, Phase phase, Link link, Peer peer)
            {
                var value = await http.GetStringAsync(new Uri(url, phase.ToString()));
                if (value != $"{link} · {peer}")
                    throw new InvalidOperationException(
                        $"Unexpected observation for {mode} {phase}."
                    );
            }

            if (mode != Mode.Cold)
            {
                using var invalid = await before.GetAsync(new Uri(url, "Retry"));
                if (invalid.StatusCode != HttpStatusCode.Conflict)
                    throw new InvalidOperationException("An out-of-order retry was accepted.");
                await Expect(before, Phase.Warm, Link.Initial, Peer.Anonymous);
            }
            switch (mode)
            {
                case Mode.Keep:
                    await Expect(before, Phase.Probe, Link.Reused, Peer.Anonymous);
                    await Expect(before, Phase.Retry, Link.Reused, Peer.Anonymous);
                    break;
                case Mode.Close:
                    await Expect(inserted, Phase.Probe, Link.Reconnected, Peer.Matched);
                    await Expect(inserted, Phase.Retry, Link.Reconnected, Peer.Matched);
                    break;
                case Mode.Cold:
                    await Expect(inserted, Phase.Probe, Link.FirstContact, Peer.Matched);
                    await Expect(inserted, Phase.Retry, Link.Reused, Peer.Matched);
                    break;
            }
        }
    }
}
