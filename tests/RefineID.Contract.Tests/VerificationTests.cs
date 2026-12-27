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
         "content":"Intact","signature_valid":true,"chain":"Unverified",
         "revocation":{"kind":"Unavailable"},"proven":null,"claimed":"2026-01-01T00:00:00Z",
         "timestamps":[],"archives":[],"validated_at":"2026-01-01T12:00:00Z"}}],
         "document_timestamps":[]},"error":null}
        """;

    private static FileReport Read(string json) =>
        JsonSerializer
            .Deserialize(json, VerificationJsonContext.Default.NativeEnvelopeFileReport)!
            .Data!;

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
        Assert.Null(signer.Proven);
        Assert.NotNull(signer.Claimed);
    }

    [Theory]
    [InlineData("\"signature_valid\":true,", "")]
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
    public void Later_revocation_and_archive_proof_keep_their_types()
    {
        string json = Reply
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
