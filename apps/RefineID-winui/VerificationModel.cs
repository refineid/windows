// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Collections.Immutable;
using System.Text.Json;
using System.Text.Json.Serialization;

// The only parser for the verification reply. No other settings replies
// change their deserialization policy. A missing field is never a success.
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower,
    RespectRequiredConstructorParameters = true,
    RespectNullableAnnotations = true,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    GenerationMode = JsonSourceGenerationMode.Metadata
)]
[JsonSerializable(typeof(NativeEnvelope<FileReport>))]
internal sealed partial class VerificationJsonContext : JsonSerializerContext;

internal sealed record VerifiedFile(string Name, FileReport Report);

[JsonPolymorphic(TypeDiscriminatorPropertyName = "kind")]
[JsonDerivedType(typeof(VerifiedDocument), "Verified")]
[JsonDerivedType(typeof(UnreadableDocument), "Unreadable")]
[JsonDerivedType(typeof(UnsignedDocument), "Unsigned")]
[JsonDerivedType(typeof(UnsupportedDocument), "Unsupported")]
[JsonDerivedType(typeof(OversizedDocument), "TooLarge")]
[JsonDerivedType(typeof(ReadFailure), "ReadFailed")]
internal abstract record FileReport;

internal sealed record UnreadableDocument : FileReport;

internal sealed record UnsignedDocument : FileReport;

internal sealed record UnsupportedDocument : FileReport;

internal sealed record OversizedDocument : FileReport;

internal sealed record ReadFailure : FileReport;

internal sealed record VerifiedDocument(
    VerificationVerdict Verdict,
    ListEvidence Lists,
    ImmutableArray<SignatureEvidence> Signatures,
    ImmutableArray<TimeEvidence> DocumentTimestamps
) : FileReport, IJsonOnDeserialized
{
    // The digest alone is insufficient if the signature binding it failed.
    internal bool SignedContentUnchanged =>
        Signatures.Any(row => row.Countersigns is null)
        && Signatures.All(row =>
            row.Countersigns is not null
            || row.Assessment
                is JudgedSignature { Content: SignedContent.Intact, SignatureValid: true }
        );

    internal IEnumerable<TimeEvidence> DocumentTimeProblems =>
        DocumentTimestamps.Where(stamp => stamp is not AnchoredTime);

    // Presentation only. Core supplies the verdict. Never collapse a warning,
    // a counter-signature, or a time assertion without a trusted anchor.
    internal JudgedSignature? RoutineSigner =>
        Verdict == VerificationVerdict.Valid
        && Signatures is [{ Countersigns: null, Assessment: JudgedSignature signer }]
        && signer.Revocation is GoodStatus
        && signer.Preservation is not RenewalDue
        && signer.Timestamps.All(stamp => stamp is AnchoredTime)
        && signer.Archives.All(stamp => stamp is AnchoredTime)
        && !DocumentTimeProblems.Any()
            ? signer
            : null;

    // Reject malformed wire shapes once, before a verdict can reach XAML.
    // Core alone judges signatures. Counter-signatures cannot vouch for a document.
    void IJsonOnDeserialized.OnDeserialized()
    {
        if (
            Signatures.IsDefaultOrEmpty
            || Signatures.Any(row => row is null)
            || DocumentTimestamps.IsDefault
            || DocumentTimestamps.Any(stamp => stamp is null)
        )
        {
            throw new JsonException();
        }

        bool hasDocumentSignature = false;
        for (int index = 0; index < Signatures.Length; index++)
        {
            SignatureEvidence row = Signatures[index];
            if (
                row.Countersigns is { } target
                && (
                    target.Index < 0
                    || target.Index >= Signatures.Length
                    || target.Index == index
                    || !string.Equals(
                        Signatures[target.Index].Signer,
                        target.Signer,
                        StringComparison.Ordinal
                    )
                )
            )
            {
                throw new JsonException();
            }

            if (
                row.Assessment is JudgedSignature signer
                && signer.Verdict == VerificationVerdict.Valid
                && (
                    Lists is not CurrentLists
                    || signer.Content != SignedContent.Intact
                    || !signer.SignatureValid
                    || signer.Chain != CertificatePath.Anchored
                    || signer.Revocation is Revoked or UnavailableStatus
                )
            )
            {
                throw new JsonException();
            }

            if (
                row.Assessment is JudgedSignature { Preservation: ArchiveEvidence } archival
                && !archival.Archives.Any(time => time is AnchoredTime)
                && !DocumentTimestamps.Any(time => time is AnchoredTime)
            )
            {
                throw new JsonException();
            }
            if (row.Countersigns is null)
            {
                hasDocumentSignature = true;
                if (
                    Verdict == VerificationVerdict.Valid
                    && row.Assessment is not JudgedSignature { Verdict: VerificationVerdict.Valid }
                )
                {
                    throw new JsonException();
                }
            }
        }

        if (!hasDocumentSignature && Verdict == VerificationVerdict.Valid)
        {
            throw new JsonException();
        }
    }
}

internal sealed record SignatureEvidence(
    string? Signer,
    CounterTarget? Countersigns,
    SignatureAssessment Assessment
);

internal sealed record CounterTarget(int Index, string? Signer);

[JsonPolymorphic(TypeDiscriminatorPropertyName = "kind")]
[JsonDerivedType(typeof(UnsupportedSignature), "Unsupported")]
[JsonDerivedType(typeof(JudgedSignature), "Judged")]
internal abstract record SignatureAssessment;

internal sealed record UnsupportedSignature : SignatureAssessment;

[JsonPolymorphic(TypeDiscriminatorPropertyName = "kind")]
[JsonDerivedType(typeof(UnverifiedContent), "Unverified")]
[JsonDerivedType(typeof(BasicEvidence), "Basic")]
[JsonDerivedType(typeof(TimestampedEvidence), "Timestamped")]
[JsonDerivedType(typeof(LongTermEvidence), "LongTerm")]
[JsonDerivedType(typeof(RenewBefore), "RenewBefore")]
[JsonDerivedType(typeof(RenewalDue), "RenewalDue")]
internal abstract record Preservation;

internal sealed record UnverifiedContent : Preservation;

internal sealed record BasicEvidence : Preservation;

internal sealed record TimestampedEvidence : Preservation;

internal sealed record LongTermEvidence : Preservation;

internal abstract record ArchiveEvidence(DateTimeOffset Until) : Preservation;

internal sealed record RenewBefore(DateTimeOffset Until) : ArchiveEvidence(Until);

internal sealed record RenewalDue(DateTimeOffset Until) : ArchiveEvidence(Until);

internal sealed record JudgedSignature(
    Preservation Preservation,
    VerificationVerdict Verdict,
    string? Issuer,
    SignedContent Content,
    bool SignatureValid,
    CertificatePath Chain,
    CertificateStatus Revocation,
    DateTimeOffset? Proven,
    ImmutableArray<TimeEvidence> Timestamps,
    ImmutableArray<TimeEvidence> Archives,
    DateTimeOffset ValidatedAt
) : SignatureAssessment, IJsonOnDeserialized
{
    internal bool HasMatchingTimestamp =>
        Timestamps.Any(stamp => stamp is AnchoredTime anchored && anchored.Time == Proven);

    void IJsonOnDeserialized.OnDeserialized()
    {
        // Cross-field wire invariants only. Core judges the path, the imprint
        // and the renewal boundary against a single verification clock.
        bool intact = Content == SignedContent.Intact && SignatureValid;
        if (
            (Preservation is UnverifiedContent) == intact
            || (intact && (Preservation is BasicEvidence) != (Proven is null))
            || (
                Preservation is LongTermEvidence or ArchiveEvidence
                // A sealed revision can carry good evidence even when the
                // current status is unavailable or records a later revocation.
                && (Chain != CertificatePath.Anchored || Revocation is Revoked)
            )
            || (Preservation is ArchiveEvidence archive && archive.Until <= Proven)
        )
        {
            throw new JsonException();
        }
        if (Revocation is RevokedAfterProof later && (Proven is null || later.At <= Proven))
        {
            throw new JsonException();
        }
        if (
            Timestamps.IsDefault
            || Timestamps.Any(stamp => stamp is null)
            || Archives.IsDefault
            || Archives.Any(stamp => stamp is null)
        )
        {
            throw new JsonException();
        }
    }
}

// System.Text.Json otherwise accepts integers, including undefined enum members.
internal sealed class NamedValue<T> : JsonConverter<T>
    where T : struct, Enum
{
    public override T Read(
        ref Utf8JsonReader reader,
        Type typeToConvert,
        JsonSerializerOptions options
    )
    {
        if (
            reader.TokenType == JsonTokenType.String
            && reader.GetString() is { } name
            && Enum.TryParse<T>(name, out T parsed)
            && Enum.GetName(parsed) == name
        )
        {
            return parsed;
        }
        throw new JsonException();
    }

    public override void Write(Utf8JsonWriter writer, T value, JsonSerializerOptions options) =>
        writer.WriteStringValue(Enum.GetName(value) ?? throw new JsonException());
}

[JsonConverter(typeof(NamedValue<VerificationVerdict>))]
internal enum VerificationVerdict
{
    Indeterminate,
    Valid,
    NotValid,
}

[JsonConverter(typeof(NamedValue<CertificatePath>))]
internal enum CertificatePath
{
    Unverified,
    SearchExhausted,
    Anchored,
}

[JsonConverter(typeof(NamedValue<SignedContent>))]
internal enum SignedContent
{
    Changed,
    LaterChange,
    Intact,
}

[JsonPolymorphic(TypeDiscriminatorPropertyName = "kind")]
[JsonDerivedType(typeof(CurrentLists), "Current")]
[JsonDerivedType(typeof(StaleLists), "Stale")]
[JsonDerivedType(typeof(UnavailableLists), "Unavailable")]
internal abstract record ListEvidence;

internal sealed record CurrentLists(DateTimeOffset Fetched) : ListEvidence;

internal sealed record StaleLists(DateTimeOffset Fetched) : ListEvidence;

internal sealed record UnavailableLists : ListEvidence;

[JsonPolymorphic(TypeDiscriminatorPropertyName = "kind")]
[JsonDerivedType(typeof(GoodStatus), "Good")]
[JsonDerivedType(typeof(Revoked), "Revoked")]
[JsonDerivedType(typeof(RevokedAfterProof), "RevokedAfterProof")]
[JsonDerivedType(typeof(UnavailableStatus), "Unavailable")]
internal abstract record CertificateStatus;

internal sealed record GoodStatus(DateTimeOffset At) : CertificateStatus;

internal sealed record Revoked(DateTimeOffset At) : CertificateStatus;

internal sealed record RevokedAfterProof(DateTimeOffset At) : CertificateStatus;

internal sealed record UnavailableStatus : CertificateStatus;

[JsonPolymorphic(TypeDiscriminatorPropertyName = "kind")]
[JsonDerivedType(typeof(AnchoredTime), "Anchored")]
[JsonDerivedType(typeof(ClaimedTime), "Claimed")]
[JsonDerivedType(typeof(InvalidTime), "Invalid")]
[JsonDerivedType(typeof(UnsupportedTime), "Unsupported")]
internal abstract record TimeEvidence;

internal sealed record AnchoredTime(DateTimeOffset Time) : TimeEvidence;

internal sealed record ClaimedTime(DateTimeOffset Time) : TimeEvidence;

internal sealed record InvalidTime : TimeEvidence;

internal sealed record UnsupportedTime : TimeEvidence;
