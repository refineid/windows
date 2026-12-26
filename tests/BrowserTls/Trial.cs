// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
namespace BrowserTls;

using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

// The lab pins one protocol per run. A fallback would invalidate the comparison.
internal sealed class Protocol
{
    internal static Protocol Tls12 { get; } = new(SslProtocols.Tls12, "TLS 1.2");
    internal static Protocol Tls13 { get; } = new(SslProtocols.Tls13, "TLS 1.3");

    private Protocol(SslProtocols protocols, string label) =>
        (this.Protocols, this.Label) = (protocols, label);

    internal SslProtocols Protocols { get; }
    internal string Label { get; }
}

internal enum Mode
{
    Keep,
    Close,
    Cold,
}

internal enum Browser
{
    Firefox,
    Edge,
    Chrome,
    Control,
}

internal enum Phase
{
    Warm,
    Probe,
    Retry,
}

internal enum Link
{
    Initial,
    Reused,
    Reconnected,
    Preconnected,
    FirstContact,
}

internal enum Peer
{
    Anonymous,
    Matched,
}

// Only the exact public test leaf selected before removal can pass. No client
// key access, system trust change, issuer-wide acceptance or chain downloads.
internal sealed class TestCard
{
    private readonly string digest;

    private TestCard(X509Certificate2 certificate) =>
        this.digest = certificate.GetCertHashString(HashAlgorithmName.SHA256);

    internal static TestCard Select(IEnumerable<X509Certificate2> candidates)
    {
        const string ClientAuth = "1.3.6.1.5.5.7.3.2"; // RFC 5280, id-kp-clientAuth
        var now = DateTime.UtcNow;
        var matches = candidates
            .Where(c =>
                c.GetNameInfo(X509NameType.SimpleName, forIssuer: true)
                    == "DVV TEST Certificates - G5R"
                && c.NotBefore.ToUniversalTime() <= now
                && now <= c.NotAfter.ToUniversalTime()
                && c.Extensions.OfType<X509KeyUsageExtension>()
                    .Any(e => e.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature))
                && c.Extensions.OfType<X509EnhancedKeyUsageExtension>()
                    .Any(e => e.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == ClientAuth))
            )
            .ToArray();
        return matches is [var leaf]
            ? new TestCard(leaf)
            : throw new InvalidOperationException(
                "Start with exactly one current DVV G5R test authentication certificate in Windows Personal."
            );
    }

    internal bool Matches(X509Certificate certificate) =>
        this.digest == certificate.GetCertHashString(HashAlgorithmName.SHA256);
}

internal sealed record Handshake(bool RequestCertificate, bool DuringWarmup);

internal sealed record Observation(Link Link, Peer Peer);

internal enum Warmup
{
    RequestCertificate,
    ServerOnly,
}

// One browser and origin. Classify from Kestrel's actual connection identity,
// never from the requested Connection header. A retry compares to the probe.
internal sealed class Trial(Mode mode, Warmup warmup)
{
    private readonly Queue<Phase> remaining = new(
        mode == Mode.Cold ? [Phase.Probe, Phase.Retry] : [Phase.Warm, Phase.Probe, Phase.Retry]
    );
    private string? previous;
    private string? warmConnection;

    // A speculative connection may precede the warm HTTP request. Record
    // policy when TLS starts, before the next request can advance the trial.
    internal Handshake HandshakeStarted()
    {
        lock (this.remaining)
        {
            var warming = this.remaining.TryPeek(out var next) && next == Phase.Warm;
            return new Handshake(warmup == Warmup.RequestCertificate || !warming, warming);
        }
    }

    internal Observation? Observe(Phase phase, string connectionId, Peer peer, Handshake handshake)
    {
        lock (this.remaining)
        {
            if (!this.remaining.TryPeek(out var expected) || expected != phase)
                return null;
            this.remaining.Dequeue();
            var link = this.previous is null
                ? mode == Mode.Cold
                    ? Link.FirstContact
                    : Link.Initial
                : this.previous == connectionId
                    ? Link.Reused
                    : Link.Reconnected;
            if (phase == Phase.Warm)
                this.warmConnection = connectionId;
            else if (handshake.DuringWarmup && connectionId != this.warmConnection)
                link = Link.Preconnected;
            this.previous = connectionId;
            return new Observation(link, peer);
        }
    }
}
