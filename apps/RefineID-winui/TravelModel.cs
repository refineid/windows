// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

// A dialog owns exactly one source. A local read cannot use a phone ticket.
internal abstract class TravelSource
{
    // RAPP §9.4 limits disclosures to the foreground. A local view can instead
    // follow the card insertion if Windows reports lock and disconnect events.
    internal bool CanStayOpenOnDeactivation(bool monitorsSession) =>
        monitorsSession && this is LocalTravelSource;
}

internal sealed class PhoneTravelSource(ulong handle, ulong ticket) : TravelSource
{
    internal ulong Handle { get; } = handle;
    internal ulong Ticket { get; } = ticket;
}

internal sealed class LocalTravelSource(string reader, string serial, uint events) : TravelSource
{
    internal string Reader { get; } = reader;
    internal string Serial { get; } = serial;
    internal uint Events { get; } = events;
}

// A new ticket is issued for each uninterrupted scanner observation.
internal sealed class TravelScanner : IJsonOnDeserialized
{
    private const byte CompletePercent = 100;

    [JsonPropertyName("ticket")]
    public required ulong Ticket { get; init; }

    [JsonPropertyName("progress")]
    public byte? Progress { get; init; }

    void IJsonOnDeserialized.OnDeserialized()
    {
        if (this.Ticket == 0 || this.Progress > CompletePercent)
        {
            throw new JsonException();
        }
    }
}

internal enum TravelPart : byte
{
    Details = (byte)'D',
    Portrait = (byte)'P',
    Signature = (byte)'S',
}

internal enum MediaMatch
{
    DifferentDocument,
    NoSignature,
    Selected,
}

internal enum TravelKind
{
    Passport,
    IdentityCard,
}

internal enum TravelSex
{
    Male,
    Female,
    Unspecified,
}

// Fields arrive from Core only after the entire result has been checked.
// A later image is accepted for exactly one previously displayed document.
internal sealed partial class TravelDisclosure : IJsonOnDeserialized
{
    [JsonPropertyName("document_type")]
    public required string Format { get; init; }

    [JsonPropertyName("issuing_country")]
    public required string Issuer { get; init; }

    [JsonPropertyName("document_number")]
    public required string Number { get; init; }

    [JsonPropertyName("surname")]
    public string? Surname { get; init; }

    [JsonPropertyName("given_names")]
    public string? GivenNames { get; init; }

    [JsonPropertyName("sex")]
    public string? SexCode { get; init; }

    [JsonPropertyName("nationality")]
    public string? Nationality { get; init; }

    [JsonPropertyName("date_of_expiry")]
    public DateOnly? Expiry { get; init; }

    [JsonPropertyName("signature_available")]
    public bool? SignatureAvailable { get; init; }

    internal TravelKind Kind { get; private set; }
    internal TravelSex? Sex { get; private set; }
    internal bool HasDetails => this.Surname is not null;

    // Match Android's travel heading without altering the chip fields or certificate names.
    [GeneratedRegex(@"\p{L}[\p{L}\p{M}]*")]
    private static partial Regex NameWord();

    // Android export order is surname first. Never include a document number.
    internal string ExportName(TravelPart part)
    {
        string kind = part switch
        {
            TravelPart.Portrait => "Portrait",
            TravelPart.Signature => "Signature",
            _ => throw new ArgumentOutOfRangeException(nameof(part)),
        };
        var name = $"{this.Surname} {this.GivenNames}".Trim();
        if (name.Length == 0 || name.IndexOfAny(System.IO.Path.GetInvalidFileNameChars()) >= 0)
        {
            name = "RefineID";
        }
        return $"{name} - {kind}.png";
    }

    internal string Heading =>
        NameWord()
            .Replace(
                $"{this.GivenNames} {this.Surname}".Trim(),
                static match =>
                    match.Value.Any(char.IsLower)
                        ? match.Value
                        : CultureInfo.InvariantCulture.TextInfo.ToTitleCase(
                            CultureInfo.InvariantCulture.TextInfo.ToLower(match.Value)
                        )
            );

    internal IEnumerable<(string Label, string Value)> Summary(CultureInfo culture)
    {
        if (this.Nationality is not string nationality || this.Expiry is not DateOnly expiry)
        {
            yield break;
        }
        bool finnish = culture.TwoLetterISOLanguageName == "fi";
        if (nationality != this.Issuer)
        {
            yield return ("TravelNationality", nationality);
            yield return ("TravelIssuer", this.Issuer);
        }
        else if (!finnish || nationality != "FIN")
        {
            yield return ("TravelNationalityIssuer", nationality);
        }
        yield return (
            this.Kind == TravelKind.Passport ? "TravelPassport" : "TravelCardNumber",
            this.Number
        );
        yield return ("TravelExpiry", expiry.ToString(finnish ? "d.M.yyyy" : "d", culture));
    }

    void IJsonOnDeserialized.OnDeserialized()
    {
        this.Kind = this.Format switch
        {
            "TD1" => TravelKind.IdentityCard,
            "TD3" => TravelKind.Passport,
            _ => throw new JsonException(),
        };
        this.Sex = this.SexCode switch
        {
            null => null,
            "F" => TravelSex.Female,
            "M" => TravelSex.Male,
            "X" => TravelSex.Unspecified,
            _ => throw new JsonException(),
        };
        if (
            string.IsNullOrEmpty(this.Issuer)
            || string.IsNullOrEmpty(this.Number)
            || this.HasDetails != (this.Sex is not null)
            || this.HasDetails != (this.Nationality is not null)
            || this.HasDetails != (this.Expiry is not null)
            || this.HasDetails != this.SignatureAvailable.HasValue
            || (!this.HasDetails && this.GivenNames is not null)
        )
        {
            throw new JsonException();
        }
    }

    internal MediaMatch MatchMedia(TravelDisclosure image, TravelPart part, bool hasPixels)
    {
        if (
            !this.HasDetails
            || image.HasDetails
            || this.Kind != image.Kind
            || this.Issuer != image.Issuer
            || this.Number != image.Number
        )
        {
            return MediaMatch.DifferentDocument;
        }
        return (part, hasPixels) switch
        {
            (TravelPart.Portrait or TravelPart.Signature, true) => MediaMatch.Selected,
            (TravelPart.Signature, false) => MediaMatch.NoSignature,
            _ => throw new ArgumentException(
                "Expected a portrait or a signature response.",
                nameof(part)
            ),
        };
    }
}
