// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID.Contract.Tests;

using System.Text.Json;
using Xunit;

public sealed class VerificationTests
{
    private const string Reply = """
        {"ok":true,"data":{"kind":"Verified","verdict":"Indeterminate",
         "lists":{"kind":"Current","fetched":"2026-01-01T12:00:00Z"},
         "signatures":[{"signer":"Sample signer","countersigns":null,
         "assessment":{"kind":"Judged","verdict":"Indeterminate","issuer":"Sample issuer",
         "preservation":{"kind":"Basic"},"content":"Intact","signature_valid":true,"chain":"Unverified",
         "revocation":{"kind":"Unavailable"},"proven":null,
         "timestamps":[],"archives":[],"validated_at":"2026-01-01T12:00:00Z"}}],
         "document_timestamps":[]},"error":null}
        """;

    private static FileReport Read(string json) =>
        JsonSerializer
            .Deserialize(json, VerificationJsonContext.Default.NativeEnvelopeFileReport)!
            .Data!;

    [Fact]
    public void An_oversized_document_has_no_signature_verdict()
    {
        const string Oversized = """{"ok":true,"data":{"kind":"TooLarge"},"error":null}""";
        Assert.IsType<OversizedDocument>(Read(Oversized));
        Assert.Throws<JsonException>(() =>
            Read(
                Oversized.Replace(
                    "\"TooLarge\"",
                    "\"TooLarge\",\"verdict\":\"Valid\"",
                    StringComparison.Ordinal
                )
            )
        );
    }

    [Fact]
    public void An_intact_signature_does_not_prove_trust_or_time()
    {
        var document = Assert.IsType<VerifiedDocument>(Read(Reply));
        Assert.Equal(VerificationVerdict.Indeterminate, document.Verdict);
        var signer = Assert.IsType<JudgedSignature>(Assert.Single(document.Signatures).Assessment);
        Assert.Equal(SignedContent.Intact, signer.Content);
        Assert.True(signer.SignatureValid);
        Assert.Equal(CertificatePath.Unverified, signer.Chain);
        Assert.IsType<UnavailableStatus>(signer.Revocation);
        Assert.IsType<BasicEvidence>(signer.Preservation);
        Assert.Null(signer.Proven);
        Assert.Empty(signer.Timestamps);
        Assert.Null(document.RoutineSigner);
    }

    [Theory]
    [InlineData("\"signature_valid\":true,", "")]
    [InlineData("\"proven\":null", "\"proven\":null,\"claimed\":\"2026-01-01T00:00:00Z\"")]
    [InlineData("\"preservation\":{\"kind\":\"Basic\"},", "")]
    [InlineData("\"Basic\"", "\"Timestamped\"")]
    [InlineData("\"Basic\"", "\"LongTerm\"")]
    [InlineData("\"Basic\"", "\"RenewalDue\"")]
    [InlineData("\"Basic\"", "\"Basic\",\"until\":\"2030-01-01T00:00:00Z\"")]
    [InlineData("\"Intact\"", "\"Changed\"")]
    [InlineData("\"Intact\"", "\"SomethingElse\"")]
    [InlineData("\"Indeterminate\"", "1")]
    [InlineData("\"Indeterminate\"", "\"Valid, Indeterminate\"")]
    [InlineData("\"Unverified\"", "\"0\"")]
    [InlineData("\"Indeterminate\"", "\"Valid\"")]
    [InlineData("\"Judged\"", "\"Unexpected\"")]
    [InlineData("\"Unavailable\"", "\"Good\"")]
    [InlineData("\"archives\":[]", "\"archives\":[null]")]
    [InlineData("\"document_timestamps\":[]", "\"document_timestamps\":null")]
    [InlineData("\"revocation\":{\"kind\":\"Unavailable\"}", "\"revocation\":null")]
    public void Missing_unknown_or_contradictory_evidence_fails_closed(
        string old,
        string replacement
    )
    {
        Assert.ThrowsAny<JsonException>(() =>
            Read(Reply.Replace(old, replacement, StringComparison.Ordinal))
        );
    }

    [Fact]
    public void Integrity_does_not_imply_trust_and_requires_all_primary_signatures()
    {
        var document = Assert.IsType<VerifiedDocument>(Read(Reply));
        Assert.True(document.SignedContentUnchanged);
        Assert.Equal(VerificationVerdict.Indeterminate, document.Verdict);
        var row = Assert.Single(document.Signatures);
        var good = Assert.IsType<JudgedSignature>(row.Assessment);
        foreach (
            var problem in new SignatureAssessment[]
            {
                good with
                {
                    Content = SignedContent.Changed,
                },
                good with
                {
                    Content = SignedContent.LaterChange,
                },
                good with
                {
                    SignatureValid = false,
                },
                new UnsupportedSignature(),
            }
        )
        {
            var mixed = document with { Signatures = [row, row with { Assessment = problem }] };
            Assert.False(mixed.SignedContentUnchanged);
        }
        var times = document with
        {
            DocumentTimestamps =
            [
                new AnchoredTime(good.ValidatedAt.AddSeconds(1)),
                new InvalidTime(),
            ],
        };
        Assert.IsType<InvalidTime>(Assert.Single(times.DocumentTimeProblems));
    }

    [Fact]
    public void Only_the_exact_anchored_time_can_stand_for_the_proof()
    {
        var document = Assert.IsType<VerifiedDocument>(Read(Reply));
        var signer = Assert.IsType<JudgedSignature>(Assert.Single(document.Signatures).Assessment);
        var proof = signer.ValidatedAt;
        var stamped = signer with { Preservation = new TimestampedEvidence(), Proven = proof };
        Assert.True((stamped with { Timestamps = [new AnchoredTime(proof)] }).HasMatchingTimestamp);
        Assert.False((stamped with { Timestamps = [new ClaimedTime(proof)] }).HasMatchingTimestamp);
        Assert.False(
            (
                stamped with
                {
                    Timestamps = [new AnchoredTime(proof.AddSeconds(1))],
                }
            ).HasMatchingTimestamp
        );
    }

    [Theory]
    [InlineData("RenewBefore")]
    [InlineData("RenewalDue")]
    public void Only_a_verified_archive_carries_a_renewal_instant(string kind)
    {
        const string deadline = "2030-01-01T00:00:00Z";
        const string stamp = "{\"kind\":\"Anchored\",\"time\":\"2026-01-01T11:00:00Z\"}";
        string json = Reply
            .Replace("\"Basic\"", $"\"{kind}\",\"until\":\"{deadline}\"", StringComparison.Ordinal)
            .Replace("Indeterminate", "Valid", StringComparison.Ordinal)
            .Replace("Unverified", "Anchored", StringComparison.Ordinal)
            .Replace(
                "\"Unavailable\"",
                "\"Good\",\"at\":\"2026-01-01T12:00:00Z\"",
                StringComparison.Ordinal
            )
            .Replace(
                "\"proven\":null",
                "\"proven\":\"2026-01-01T10:00:00Z\"",
                StringComparison.Ordinal
            )
            .Replace(
                "\"document_timestamps\":[]",
                $"\"document_timestamps\":[{stamp}]",
                StringComparison.Ordinal
            );
        var document = Assert.IsType<VerifiedDocument>(Read(json));
        var signer = Assert.IsType<JudgedSignature>(Assert.Single(document.Signatures).Assessment);
        var archive = Assert.IsAssignableFrom<ArchiveEvidence>(signer.Preservation);
        Assert.Equal(kind == "RenewalDue", archive is RenewalDue);
        Assert.Equal(kind == "RenewBefore", document.RoutineSigner == signer);
        Assert.Null((document with { DocumentTimestamps = [new InvalidTime()] }).RoutineSigner);
        Assert.Null(
            (
                document with
                {
                    Signatures = [.. document.Signatures, .. document.Signatures],
                }
            ).RoutineSigner
        );
        // A later revocation does not invalidate the earlier sealed proof.
        string after = json.Replace("\"Good\"", "\"RevokedAfterProof\"", StringComparison.Ordinal);
        var later = Assert.IsType<VerifiedDocument>(Read(after));
        Assert.Equal(VerificationVerdict.Valid, later.Verdict);
        Assert.Null(later.RoutineSigner);
        Assert.ThrowsAny<JsonException>(() =>
            Read(after.Replace("12:00:00Z", "10:00:00Z", StringComparison.Ordinal))
        );
        Assert.ThrowsAny<JsonException>(() =>
            Read(after.Replace("RevokedAfterProof", "Revoked", StringComparison.Ordinal))
        );
        string noStatus = json.Replace(
            "\"Good\",\"at\":\"2026-01-01T12:00:00Z\"",
            "\"Unavailable\"",
            StringComparison.Ordinal
        );
        Assert.ThrowsAny<JsonException>(() => Read(noStatus));
        var pending = Assert.IsType<VerifiedDocument>(
            Read(noStatus.Replace("\"Valid\"", "\"Indeterminate\"", StringComparison.Ordinal))
        );
        Assert.Equal(VerificationVerdict.Indeterminate, pending.Verdict);
        Assert.Equal(
            DateTimeOffset.Parse(deadline, System.Globalization.CultureInfo.InvariantCulture),
            archive.Until
        );
        Assert.ThrowsAny<JsonException>(() =>
            Read(json.Replace(stamp, "", StringComparison.Ordinal))
        );
        Assert.ThrowsAny<JsonException>(() =>
            Read(json.Replace(deadline, "2024-01-01T00:00:00Z", StringComparison.Ordinal))
        );
    }

    [Fact]
    public void Later_revocation_and_archive_proof_keep_their_types()
    {
        string json = Reply
            .Replace("Basic", "Timestamped", StringComparison.Ordinal)
            .Replace("Indeterminate", "Valid", StringComparison.Ordinal)
            .Replace("Unverified", "Anchored", StringComparison.Ordinal)
            .Replace(
                "\"Unavailable\"",
                "\"RevokedAfterProof\",\"at\":\"2026-01-02T00:00:00Z\"",
                StringComparison.Ordinal
            )
            .Replace(
                "\"proven\":null",
                "\"proven\":\"2026-01-01T10:00:00Z\"",
                StringComparison.Ordinal
            )
            .Replace(
                "\"archives\":[]",
                "\"archives\":[{\"kind\":\"Anchored\",\"time\":\"2026-01-01T10:00:00Z\"}]",
                StringComparison.Ordinal
            );
        var document = Assert.IsType<VerifiedDocument>(Read(json));
        var signer = Assert.IsType<JudgedSignature>(Assert.Single(document.Signatures).Assessment);
        Assert.IsType<RevokedAfterProof>(signer.Revocation);
        Assert.IsType<AnchoredTime>(Assert.Single(signer.Archives));
        Assert.ThrowsAny<JsonException>(() =>
            Read(json.Replace("Current", "Stale", StringComparison.Ordinal))
        );
    }
}
