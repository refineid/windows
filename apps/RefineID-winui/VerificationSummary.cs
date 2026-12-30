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
            string notice =
                document.Verdict == VerificationVerdict.Valid
                    ? string.Join(" ", Notices(document))
                    : SummaryText(document.Lists, primary);
            this.ShowCheck = document.Verdict == VerificationVerdict.Valid && notice.Length == 0;
            this.Explanation = document.SignedContentUnchanged
                ? (Strings.Get("VerifyUnchanged") + " " + notice).TrimEnd()
                : notice;
            // The verdict already covers routine checks. Show the facts that vary by signer.
            if (document.RoutineSigner is { } signer)
            {
                var row = document.Signatures[0];
                this.Signers = new SignerSection[]
                {
                    new(SignerName(row.Signer), string.Empty, TimeFacts(signer).ToArray(), []),
                };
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
                OversizedDocument => Strings.Get("VerifyTooLarge"),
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
    public bool HasEvidence => this.Evidence.Count != 0;
    internal VerificationVerdict? Result { get; }

    public bool HasDetails => this.Result.HasValue;
    public bool IsMessage => !this.HasDetails;
    public bool HasExplanation => this.Explanation.Length != 0;
    public bool ShowError { get; }
    public bool ShowCheck { get; }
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
            CertificatePath.Anchored when signer.Revocation is UnavailableStatus => Strings.Get(
                "VerifyStatusUnknown"
            ),
            CertificatePath.Unverified => Strings.Get("VerifyChainSummary"),
            _ => string.Empty,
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
        if (signer.Content != SignedContent.Intact)
        {
            yield return new(
                Strings.Get("VerifyIntegrity"),
                Strings.Get(
                    signer.Content == SignedContent.LaterChange
                        ? "VerifyLaterChange"
                        : "VerifyChanged"
                )
            );
        }
        if (!signer.SignatureValid)
        {
            yield return new(Strings.Get("VerifySigner"), Strings.Get("VerifyBadSignature"));
        }
        if (signer.Chain != CertificatePath.Anchored)
        {
            yield return new(
                Strings.Get("VerifySignerCertificate"),
                Strings.Get(
                    signer.Chain == CertificatePath.SearchExhausted
                        ? "VerifyChainLimit"
                        : "VerifyUntrusted"
                )
            );
            if (signer.Issuer is { } issuer)
            {
                yield return new(Strings.Get("VerifyIssuer"), DisplayName(issuer));
            }
        }
        if (
            signer.Revocation is Revoked or RevokedAfterProof
            || (signer.Chain == CertificatePath.Anchored && signer.Revocation is UnavailableStatus)
        )
        {
            yield return new(
                Strings.Get("VerifySignerCertificate"),
                signer.Revocation switch
                {
                    Revoked revoked => Strings.Format("VerifyRevoked", Time(revoked.At)),
                    RevokedAfterProof later => Strings.Format("VerifyRevokedLater", Time(later.At)),
                    _ => Strings.Get("VerifyStatusUnknown"),
                }
            );
        }
    }

    private static IEnumerable<VerificationFact> TimeFacts(JudgedSignature signer)
    {
        // Show one proven instant. Only a signature timestamp can carry
        // that label. A document or archive timestamp proves an upper bound.
        if (signer.Proven is { } proof)
        {
            yield return new(
                Strings.Get(signer.HasMatchingTimestamp ? "VerifyTime" : "VerifyProven"),
                Time(proof)
            );
        }
        foreach (TimeEvidence stamp in signer.Timestamps.Where(stamp => stamp is not AnchoredTime))
        {
            yield return new(Strings.Get("VerifyTime"), StampProblem(stamp));
        }
        foreach (TimeEvidence stamp in signer.Archives.Where(stamp => stamp is not AnchoredTime))
        {
            yield return new(Strings.Get("VerifyArchive"), StampProblem(stamp));
        }
        if (signer.Preservation is UnverifiedContent)
        {
            yield break;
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
        foreach (TimeEvidence stamp in document.DocumentTimeProblems)
        {
            yield return new(Strings.Get("VerifyDocumentTime"), StampProblem(stamp));
        }
        if (document.Lists is not CurrentLists)
        {
            yield return new(
                Strings.Get("VerifyTrustedLists"),
                document.Lists is StaleLists stale
                    ? Strings.Format("VerifyExpired", Time(stale.Fetched))
                    : Strings.Get("VerifyUnavailable")
            );
        }
    }

    private static string Time(DateTimeOffset value) =>
        value.ToLocalTime().ToString("G", CultureInfo.CurrentCulture);

    private static string StampProblem(TimeEvidence stamp) =>
        stamp switch
        {
            ClaimedTime claimed => Strings.Format("VerifyUnproven", Time(claimed.Time)),
            InvalidTime => Strings.Get("SignatureInvalid"),
            _ => Strings.Get("VerifyUnsupported"),
        };
}
