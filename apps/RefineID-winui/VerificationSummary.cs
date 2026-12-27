// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Globalization;
using System.Text;

/// <summary>Localized facts, in display order. No trust decisions are made here.</summary>
internal sealed record VerificationFact(string Label, string Value);

internal sealed record SignerSection(
    string Name,
    string Verdict,
    IReadOnlyList<VerificationFact> Facts,
    IReadOnlyList<VerificationFact> Times
)
{
    public bool HasVerdict => this.Verdict.Length != 0;
    public bool HasTimes => this.Times.Count != 0;
}

internal sealed class VerificationSummary
{
    internal VerificationSummary(VerifiedFile file)
    {
        this.Name = DisplayName(file.Name);
        if (file.Report is VerifiedDocument document)
        {
            this.Result = document.Verdict;
            var primary = document
                .Signatures.Where(row => row.Countersigns is null)
                .Select(row => row.Assessment)
                .ToArray();
            // An unsupported profile can block the whole file without proving
            // that a signature is bad. Reserve the cross for a judged failure.
            this.ShowError =
                document.Verdict == VerificationVerdict.NotValid
                && primary.Any(row =>
                    row is JudgedSignature { Verdict: VerificationVerdict.NotValid }
                );
            this.Verdict = Strings.Get(
                document.Verdict switch
                {
                    VerificationVerdict.Valid => primary.Length == 1
                        ? "VerifyComplete"
                        : "VerifyAllValid",
                    _ when primary.Length == 0 => "VerifyNoSignature",
                    _ when this.ShowError => primary.Length == 1
                        ? "VerifyInvalid"
                        : "VerifyOneInvalid",
                    _ => primary.Length == 1 ? "VerifyUnconfirmed" : "VerifyNotAllConfirmed",
                }
            );
            this.Explanation =
                document.Verdict == VerificationVerdict.Valid
                    ? string.Join(" ", Notices(document))
                    : SummaryText(document.Lists, primary);
            // Keep a single routine result short. Problems and relationships
            // between signatures must be visible without a second disclosure.
            if (document.RoutineSigner is { } signer)
            {
                var row = document.Signatures[0];
                this.Signers =
                [
                    new(SignerName(row.Signer), string.Empty, TimeFacts(signer).ToArray(), []),
                ];
                this.Checks = [.. SignerFacts(row), .. DocumentFacts(document)];
                return;
            }

            bool numbered = document.Signatures.Any(row => row.Countersigns is not null);
            this.Signers = document
                .Signatures.Select((row, index) => Section(row, numbered ? index : null))
                .ToArray();
            this.Evidence = DocumentFacts(document).ToArray();
        }
        else
        {
            this.Verdict = file.Report switch
            {
                UnsignedDocument => Strings.Get("VerifyNoSignature"),
                UnsupportedDocument => Strings.Get("VerifyUnsupported"),
                ReadFailure => Strings.Get("VerifyReadFailed"),
                UnreadableDocument => Strings.Get("VerifyUnreadable"),
                _ => Strings.Get("VerificationUnavailable"),
            };
        }
    }

    public string Name { get; }
    public string Verdict { get; }
    public string Explanation { get; } = string.Empty;
    public IReadOnlyList<SignerSection> Signers { get; } = [];
    public IReadOnlyList<VerificationFact> Evidence { get; } = [];
    public IReadOnlyList<VerificationFact> Checks { get; } = [];
    public bool HasEvidence => this.Evidence.Count != 0;
    public bool HasChecks => this.Checks.Count != 0;
    internal VerificationVerdict? Result { get; }

    public bool HasDetails => this.Result.HasValue;
    public bool IsMessage => !this.HasDetails;
    public bool HasExplanation => this.Explanation.Length != 0;
    public bool ShowError { get; }
    public bool ShowCheck => this.Result == VerificationVerdict.Valid && !this.HasExplanation;
    public string AccessibleName => $"{this.Name}, {this.Verdict} {this.Explanation}".TrimEnd();

    private static string VerdictText(VerificationVerdict verdict) =>
        verdict switch
        {
            VerificationVerdict.Valid => Strings.Get("SignatureValid"),
            VerificationVerdict.NotValid => Strings.Get("SignatureInvalid"),
            _ => Strings.Get("SignatureIndeterminate"),
        };

    // Isolate names supplied by a file or certificate from trusted status text.
    private static string DisplayName(string value)
    {
        var name = new StringBuilder();
        foreach (Rune rune in value.EnumerateRunes())
        {
            if (
                Rune.GetUnicodeCategory(rune)
                is UnicodeCategory.Control
                    or UnicodeCategory.LineSeparator
                    or UnicodeCategory.ParagraphSeparator
                    or UnicodeCategory.Format
            )
            {
                // A backslash cannot occur in a Windows file name.
                _ = name.Append(CultureInfo.InvariantCulture, $"\\u{{{rune.Value:X}}}");
            }
            else
            {
                _ = name.Append(rune.ToString());
            }
        }
        return name.ToString();
    }

    private static string SignerName(string? value) =>
        value is not null && DisplayName(value).Trim() is { Length: > 0 } name
            ? name
            : Strings.Get("VerifyUnknownSigner");

    // Only the primary signatures decide the document verdict. The summary
    // selects an explanation for that verdict, never a new aggregate result.
    private static string SummaryText(ListEvidence lists, SignatureAssessment[] primary)
    {
        if (primary.Length == 0)
        {
            return string.Empty;
        }

        if (primary.Any(row => row is JudgedSignature { Content: not SignedContent.Intact }))
        {
            return Strings.Get("VerifyChangedSummary");
        }
        if (primary.Any(row => row is JudgedSignature { SignatureValid: false }))
        {
            return Strings.Get("VerifyBadSignature");
        }
        if (primary.Any(row => row is JudgedSignature { Revocation: Revoked }))
        {
            return Strings.Get("VerifyRevokedSummary");
        }
        if (primary.Any(row => row is UnsupportedSignature))
        {
            return Strings.Get("VerifyUnsupportedSignature");
        }
        if (lists is StaleLists)
        {
            return Strings.Get("TrustedListsStaleWarning");
        }
        if (lists is UnavailableLists)
        {
            return Strings.Get("VerifyMissingLists");
        }
        if (primary is not [JudgedSignature signer])
        {
            return Strings.Get("VerifyMultiple");
        }
        return signer.Chain switch
        {
            CertificatePath.SearchExhausted => Strings.Get("VerifyChainLimit"),
            CertificatePath.Unverified => Strings.Get("VerifyChainSummary"),
            _ => Strings.Get("VerifyStatusUnknown"),
        };
    }

    private static IEnumerable<string> Notices(VerifiedDocument document)
    {
        if (
            document.Signatures.Any(row =>
                row.Countersigns is not null
                && row.Assessment is not JudgedSignature { Verdict: VerificationVerdict.Valid }
            )
        )
        {
            yield return Strings.Get("VerifyCounterProblem");
        }
        if (
            document.Signatures.Any(row =>
                row.Assessment is JudgedSignature { Preservation: RenewalDue }
            )
        )
        {
            yield return Strings.Get("VerifyArchiveDue");
        }
    }

    private static string NumberedSigner(int index, string? name) =>
        string.Create(CultureInfo.CurrentCulture, $"#{index + 1} {SignerName(name)}");

    private static SignerSection Section(SignatureEvidence row, int? number) =>
        new(
            number is int index ? NumberedSigner(index, row.Signer) : SignerName(row.Signer),
            row.Assessment is JudgedSignature judged
                ? VerdictText(judged.Verdict)
                : Strings.Get("VerifyUnsupported"),
            SignerFacts(row).ToArray(),
            row.Assessment is JudgedSignature signer ? TimeFacts(signer).ToArray() : []
        );

    private static IEnumerable<VerificationFact> SignerFacts(SignatureEvidence row)
    {
        if (row.Countersigns is { } target)
        {
            yield return new(
                Strings.Get("VerifyCountersigns"),
                NumberedSigner(target.Index, target.Signer)
            );
        }
        if (row.Assessment is not JudgedSignature signer)
        {
            yield return new(
                Strings.Get("VerifySigner"),
                Strings.Get("VerifyUnsupportedSignature")
            );
            yield break;
        }
        if (signer.Issuer is { } issuer)
        {
            yield return new(Strings.Get("VerifyIssuer"), DisplayName(issuer));
        }
        yield return new(
            Strings.Get("VerifyIntegrity"),
            signer.Content switch
            {
                SignedContent.Intact => Strings.Get("VerifyIntact"),
                SignedContent.LaterChange => Strings.Get("VerifyLaterChange"),
                _ => Strings.Get("VerifyChanged"),
            }
        );
        yield return new(
            Strings.Get("VerifyCrypto"),
            signer.SignatureValid ? Strings.Get("VerifyMatches") : Strings.Get("VerifyMismatch")
        );
        yield return new(
            Strings.Get("VerifyChain"),
            signer.Chain switch
            {
                CertificatePath.Anchored => Strings.Get("VerifyTrusted"),
                CertificatePath.SearchExhausted => Strings.Get("VerifyChainLimit"),
                _ => Strings.Get("VerifyUntrusted"),
            }
        );
        yield return new(
            Strings.Get("VerifyRevocation"),
            signer.Revocation switch
            {
                GoodStatus good => Strings.Format("VerifyGood", Time(good.At)),
                Revoked revoked => Strings.Format("VerifyRevoked", Time(revoked.At)),
                RevokedAfterProof later => Strings.Format("VerifyRevokedLater", Time(later.At)),
                _ => Strings.Get("VerifyNoEvidence"),
            }
        );
        if (signer.ValidatedAt != signer.Proven)
        {
            yield return new(Strings.Get("VerifyValidation"), Time(signer.ValidatedAt));
        }
    }

    private static IEnumerable<VerificationFact> TimeFacts(JudgedSignature signer)
    {
        if (signer.Proven is { } proven && !signer.HasMatchingTimestamp)
        {
            yield return new(Strings.Get("VerifyProven"), Time(proven));
        }
        if (signer.Timestamps.IsEmpty && signer.Proven is null)
        {
            yield return new(Strings.Get("VerifyTime"), Strings.Get("VerifyNoTime"));
        }
        foreach (TimeEvidence stamp in signer.Timestamps)
        {
            yield return new(Strings.Get("VerifyTime"), Stamp(stamp));
        }
        foreach (TimeEvidence stamp in signer.Archives)
        {
            yield return new(Strings.Get("VerifyArchive"), Stamp(stamp));
        }
        yield return new(
            Strings.Get("VerifyLevel"),
            signer.Preservation switch
            {
                BasicEvidence => Strings.Get("VerifyBasicLevel"),
                TimestampedEvidence => Strings.Get("VerifyTimeLevel"),
                LongTermEvidence => Strings.Get("VerifyLongTermLevel"),
                ArchiveEvidence => Strings.Get("VerifyArchiveLevel"),
                _ => Strings.Get("VerifyUnverifiedLevel"),
            }
        );
        if (signer.Preservation is ArchiveEvidence archive)
        {
            yield return new(
                Strings.Get(archive is RenewalDue ? "VerifyRenewalDue" : "VerifyRenewBefore"),
                Time(archive.Until)
            );
        }
    }

    private static IEnumerable<VerificationFact> DocumentFacts(VerifiedDocument document)
    {
        foreach (TimeEvidence stamp in document.DocumentTimestamps)
        {
            yield return new(Strings.Get("VerifyDocumentTime"), Stamp(stamp));
        }
        yield return new(
            Strings.Get("VerifyTrustedLists"),
            document.Lists switch
            {
                CurrentLists current => Strings.Format("VerifyFetched", Time(current.Fetched)),
                StaleLists stale => Strings.Format("VerifyExpired", Time(stale.Fetched)),
                _ => Strings.Get("VerifyUnavailable"),
            }
        );
    }

    private static string Time(DateTimeOffset value) =>
        value.ToLocalTime().ToString("G", CultureInfo.CurrentCulture);

    private static string Stamp(TimeEvidence stamp) =>
        stamp switch
        {
            AnchoredTime anchored => Strings.Format("VerifyAnchored", Time(anchored.Time)),
            ClaimedTime claimed => Strings.Format("VerifyUnproven", Time(claimed.Time)),
            InvalidTime => Strings.Get("SignatureInvalid"),
            _ => Strings.Get("VerifyUnsupported"),
        };
}
