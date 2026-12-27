// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Text.Json;
using System.Text.Json.Serialization;

/// <summary>A partial or complete entry formatted as the phone displays it.</summary>
internal sealed class PairingEntry
{
    // RAPP v26.12.26 sections 3.1 and 3.2. Reject a bad paste as a whole.
    internal const int GroupSize = 2;
    private const int SymbolCount = 6;
    private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    private PairingEntry(string symbols) => this.Symbols = symbols;

    internal static PairingEntry Empty { get; } = new(string.Empty);
    internal string Symbols { get; }
    internal int ActiveGroup => this.Symbols.Length / GroupSize;
    internal bool IsComplete => this.Symbols.Length == SymbolCount;

    internal static PairingEntry? Parse(string text)
    {
        Span<char> symbols = stackalloc char[SymbolCount];
        int used = 0;
        foreach (char symbol in text)
        {
            if (symbol is ' ' or '-' or '\t' or '\n' or '\v' or '\f' or '\r')
            {
                continue;
            }

            if (!char.IsAscii(symbol) || used == SymbolCount)
            {
                return null;
            }

            char upper = char.ToUpperInvariant(symbol);
            if (!Alphabet.Contains(upper, StringComparison.Ordinal))
            {
                return null;
            }
            symbols[used++] = upper;
        }
        return new PairingEntry(new string(symbols[..used]));
    }

    internal string Group(int index)
    {
        int start = Math.Min(index * GroupSize, this.Symbols.Length);
        return this.Symbols.Substring(start, Math.Min(GroupSize, this.Symbols.Length - start));
    }

    /// <summary>Only a complete entry can start the native requester.</summary>
    internal sealed class Complete
    {
        private Complete(string symbols) => this.Symbols = symbols;

        internal string Symbols { get; }

        internal static Complete? From(PairingEntry entry) =>
            entry.IsComplete ? new Complete(entry.Symbols) : null;
    }
}

[JsonConverter(typeof(PairingPhaseConverter))]
internal enum PairingPhase
{
    Offer,
    AwaitingConfirmation,
    Paired,
    Denied,
    Cancelled,
    Failed,
}

internal sealed class PairingPhaseConverter : JsonConverter<PairingPhase>
{
    public override PairingPhase Read(
        ref Utf8JsonReader reader,
        Type typeToConvert,
        JsonSerializerOptions options
    ) =>
        reader.TokenType == JsonTokenType.String
            ? reader.GetString() switch
            {
                "offer" => PairingPhase.Offer,
                "awaiting_confirmation" => PairingPhase.AwaitingConfirmation,
                "paired" => PairingPhase.Paired,
                "denied" => PairingPhase.Denied,
                "cancelled" => PairingPhase.Cancelled,
                "failed" => PairingPhase.Failed,
                _ => throw new JsonException(),
            }
            : throw new JsonException();

    public override void Write(
        Utf8JsonWriter writer,
        PairingPhase value,
        JsonSerializerOptions options
    ) => throw new NotSupportedException();
}

/// <summary>One dialog owns one attempt until a completed handle passes to the page.</summary>
internal sealed class PairingAttempt
{
    private enum Stage
    {
        Editing,
        Starting,
        Searching,
        Confirming,
        Finished,
        Closed,
    }

    private Stage stage;
    internal bool IsEditing => this.stage == Stage.Editing;
    internal bool IsClosed => this.stage == Stage.Closed;
    internal ulong? Active { get; private set; }
    internal ulong? Result { get; private set; }

    internal void Start()
    {
        if (!this.IsEditing)
        {
            throw new InvalidOperationException();
        }
        this.stage = Stage.Starting;
    }

    // A native call can return after the user has dismissed the dialog.
    internal bool TryAttach(ulong handle)
    {
        if (this.stage != Stage.Starting)
        {
            return false;
        }
        this.Active = handle;
        this.stage = Stage.Searching;
        return true;
    }

    internal bool TryConfirm()
    {
        if (this.stage != Stage.Searching)
        {
            return false;
        }
        this.stage = Stage.Confirming;
        return true;
    }

    internal void Complete()
    {
        this.Result = this.Active ?? throw new InvalidOperationException();
        this.Active = null;
        this.stage = Stage.Finished;
    }

    internal ulong? Release(bool closing)
    {
        ulong? current = this.Active;
        this.Active = null;
        this.stage = closing ? Stage.Closed : Stage.Editing;
        return current;
    }
}
