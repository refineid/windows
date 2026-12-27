// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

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

/// <summary>The current pairing state, plus the peer once it connects.</summary>
internal sealed class PairingState : IJsonOnDeserialized
{
    [JsonPropertyName("signing_available")]
    public bool SigningAvailable { get; init; }

    [JsonPropertyName("state")]
    public required PairingPhase State { get; init; }

    void IJsonOnDeserialized.OnDeserialized()
    {
        if ((this.State == PairingPhase.AwaitingConfirmation) != (this.Peer is not null))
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
internal sealed class CardReading
{
    [JsonPropertyName("identity")]
    public CardIdentity Identity { get; init; } = new();

    [JsonPropertyName("target")]
    public required PhoneSelection Target { get; init; }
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
[JsonSerializable(typeof(SigningBatch))]
[JsonSerializable(typeof(IReadOnlyList<string>))]
internal sealed partial class RappJsonContext : JsonSerializerContext;
