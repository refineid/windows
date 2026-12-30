// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Text.Json;
using System.Text.Json.Serialization;

// A new ticket is issued for each uninterrupted scanner observation.
internal sealed class TravelScanner : IJsonOnDeserialized
{
    [JsonPropertyName("ticket")]
    public required ulong Ticket { get; init; }

    [JsonPropertyName("progress")]
    public byte? Progress { get; init; }

    void IJsonOnDeserialized.OnDeserialized()
    {
        if (this.Ticket == 0 || this.Progress > 100)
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
internal sealed class TravelDisclosure : IJsonOnDeserialized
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

    [JsonPropertyName("date_of_birth")]
    public DateOnly? Birth { get; init; }

    [JsonPropertyName("sex")]
    public string? SexCode { get; init; }

    [JsonPropertyName("personal_number")]
    public string? PersonalNumber { get; init; }

    [JsonPropertyName("nationality")]
    public string? Nationality { get; init; }

    [JsonPropertyName("date_of_expiry")]
    public DateOnly? Expiry { get; init; }

    [JsonPropertyName("signature_available")]
    public bool? SignatureAvailable { get; init; }

    internal TravelKind Kind { get; private set; }
    internal TravelSex? Sex { get; private set; }
    internal bool HasDetails => this.Surname is not null;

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
            || this.HasDetails != (this.Birth is not null)
            || this.HasDetails != (this.Sex is not null)
            || this.HasDetails != (this.Nationality is not null)
            || this.HasDetails != (this.Expiry is not null)
            || this.HasDetails != this.SignatureAvailable.HasValue
            || (
                !this.HasDetails && (this.GivenNames is not null || this.PersonalNumber is not null)
            )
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
