// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Text.Json;
using System.Text.Json.Serialization;

/// <summary>The native JSON envelope: exactly one of data or error.</summary>
internal sealed class NativeEnvelope<T>
{
    [JsonPropertyName("ok")]
    public bool Ok { get; init; }

    [JsonPropertyName("data")]
    public T? Data { get; init; }

    [JsonPropertyName("error")]
    public NativeError? Error { get; init; }
}

/// <summary>A stable native failure name and message.</summary>
internal sealed class NativeError
{
    [JsonPropertyName("code")]
    public string Code { get; init; } = string.Empty;

    [JsonPropertyName("message")]
    public string Message { get; init; } = string.Empty;
}

/// <summary>The handle of a pairing attempt in progress.</summary>
internal sealed class BeginPairingResult
{
    [JsonPropertyName("handle")]
    public ulong Handle { get; init; }
}

/// <summary>What the live session confirms about the identity shown on this page.</summary>
[JsonConverter(typeof(DisplayedCardConverter))]
internal enum DisplayedCard
{
    Unavailable,
    Unselected,
    Present,
    Signing,
}

internal sealed class DisplayedCardConverter : JsonConverter<DisplayedCard>
{
    public override DisplayedCard Read(
        ref Utf8JsonReader reader,
        Type typeToConvert,
        JsonSerializerOptions options
    ) =>
        reader.TokenType == JsonTokenType.String
            ? reader.GetString() switch
            {
                "unavailable" => DisplayedCard.Unavailable,
                "unselected" => DisplayedCard.Unselected,
                "present" => DisplayedCard.Present,
                "signing" => DisplayedCard.Signing,
                _ => throw new JsonException(),
            }
            : throw new JsonException();

    public override void Write(
        Utf8JsonWriter writer,
        DisplayedCard value,
        JsonSerializerOptions options
    ) => throw new NotSupportedException();
}

/// <summary>The current pairing state, plus the peer once it connects.</summary>
internal sealed class PairingState : IJsonOnDeserialized
{
    [JsonPropertyName("scanner")]
    public TravelScanner? Scanner { get; init; }

    // A card arriving during a standalone scan can be selected on the main
    // page. The open dialog keeps its original, independent scanner ticket.
    [JsonIgnore]
    internal ulong? ScannerAction =>
        this.Card == DisplayedCard.Unselected ? null : this.Scanner?.Ticket;

    [JsonPropertyName("displayed_card")]
    public DisplayedCard Card { get; init; }

    [JsonPropertyName("state")]
    public required PairingPhase State { get; init; }

    void IJsonOnDeserialized.OnDeserialized()
    {
        if (
            (this.State == PairingPhase.AwaitingConfirmation) != (this.Peer is not null)
            || (
                this.State != PairingPhase.Paired
                && (this.Card != DisplayedCard.Unavailable || this.Scanner is not null)
            )
        )
        {
            throw new System.Text.Json.JsonException();
        }
    }

    [JsonPropertyName("peer")]
    public PairingPeer? Peer { get; init; }

    [JsonPropertyName("pair_id_hex")]
    public string? PairIdHex { get; init; }

    [JsonPropertyName("message")]
    public string? Message { get; init; }
}

/// <summary>The authenticated peer's self-declared labels and requested profiles.</summary>
internal sealed class PairingPeer
{
    [JsonPropertyName("display_name")]
    public string DisplayName { get; init; } = string.Empty;

    [JsonPropertyName("platform")]
    public string Platform { get; init; } = string.Empty;

    [JsonPropertyName("profiles")]
    public IReadOnlyList<string> Profiles { get; init; } = [];
}

/// <summary>An acknowledged native call with no payload of its own.</summary>
internal sealed class Acknowledgement
{
    [JsonPropertyName("ok")]
    public bool Ok { get; init; }
}

/// <summary>Public identity from the same authenticated session as the displayed name.</summary>
internal sealed record PhoneSelection(
    [property: JsonPropertyName("pair")] IReadOnlyList<byte> Pair,
    [property: JsonPropertyName("authentication")] IReadOnlyList<byte> Authentication
);

internal sealed record SigningBatch(
    [property: JsonPropertyName("paths")] string[] Paths,
    [property: JsonPropertyName("target")] PhoneSelection? Target,
    [property: JsonIgnore] PdfStagingFolder? Stage
)
{
    [JsonPropertyName("pdf_folder")]
    public string? PdfFolder => this.Stage?.Location;
}

/// <summary>One remote card reading: the holder identity.</summary>
internal sealed class CardReading : IJsonOnDeserialized
{
    [JsonPropertyName("identity")]
    public required CardIdentity? Identity { get; init; }

    [JsonPropertyName("target")]
    public required PhoneSelection? Target { get; init; }

    [JsonPropertyName("scanner_only")]
    public bool ScannerOnly { get; init; }

    void IJsonOnDeserialized.OnDeserialized()
    {
        if (
            this.ScannerOnly != (this.Identity is null)
            || this.ScannerOnly != (this.Target is null)
        )
        {
            throw new JsonException();
        }
    }
}

/// <summary>The optional name on the authentication certificate.</summary>
internal sealed class CardIdentity
{
    [JsonPropertyName("display_name")]
    public string? DisplayName { get; init; }
}

/// <summary>Reflection-free serialization metadata for the RAPP boundary.</summary>
[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = false)]
[JsonSerializable(typeof(NativeEnvelope<BeginPairingResult>))]
[JsonSerializable(typeof(NativeEnvelope<PairingState>))]
[JsonSerializable(typeof(NativeEnvelope<Acknowledgement>))]
[JsonSerializable(typeof(NativeEnvelope<CardReading>))]
[JsonSerializable(typeof(NativeEnvelope<TravelDisclosure>))]
[JsonSerializable(typeof(SigningBatch))]
[JsonSerializable(typeof(IReadOnlyList<string>))]
internal sealed partial class RappJsonContext : JsonSerializerContext;

internal static class PhoneNotice
{
    // Only a version mismatch is conclusive during quiet startup.
    internal static string? ForFailure(string code, bool quiet) =>
        code switch
        {
            "version_mismatch" => "PairingVersionMismatch",
            "denied" or "cancelled" => null,
            _ when quiet => null,
            "handshake_failed" or "protocol_failure" => "PhoneCheckUpdates",
            "card_unavailable" or "no_certificate" => "PhoneCardUnavailable",
            _ => "PhoneConnectionFailed",
        };
}
