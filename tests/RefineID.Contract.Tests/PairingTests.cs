// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID.Contract.Tests;

using System.Text.Json;
using Xunit;

public sealed class PairingTests
{
    // Example from the RAPP requester conformance tests.
    private const string Example = "7KX4M9";

    [Fact]
    public void Separators_and_case_only_affect_presentation()
    {
        PairingEntry typed = Assert.IsType<PairingEntry>(PairingEntry.Parse("7k x4-m9"));
        Assert.Equal("7K", typed.Group(0));
        Assert.Equal("X4", typed.Group(1));
        Assert.Equal("M9", typed.Group(2));
        Assert.Equal(Example, PairingEntry.Complete.From(typed)?.Symbols);
        Assert.Null(PairingEntry.Complete.From(PairingEntry.Empty));
        Assert.Null(PairingEntry.Complete.From(PairingEntry.Parse("7K X4")!));
    }

    [Theory]
    [InlineData("7KX4M99")]
    [InlineData("7K!X4M9")]
    [InlineData("7KX4MI9")]
    [InlineData("7KX4M９")]
    [InlineData("7KX4M9-0")]
    public void A_bad_paste_cannot_silently_become_another_code(string text) =>
        Assert.Null(PairingEntry.Parse(text));

    [Theory]
    [InlineData("{\"state\":\"other\"}")]
    [InlineData("{\"state\":\"awaiting_confirmation\"}")]
    [InlineData("{\"state\":0}")]
    [InlineData("{}")]
    public void Unknown_or_incomplete_state_stops_the_attempt(string state) =>
        Assert.ThrowsAny<JsonException>(() => Read(state));

    [Fact]
    public void The_phone_peer_is_required_for_confirmation()
    {
        var state = Read("""{"state":"awaiting_confirmation","peer":{"display_name":"Example"}}""");
        Assert.Equal(PairingPhase.AwaitingConfirmation, state.State);
        Assert.Equal("Example", state.Peer?.DisplayName);
        Assert.Equal(PairingPhase.Paired, Read("""{"state":"paired"}""").State);
    }

    [Fact]
    public void Dismissal_rejects_late_handles_and_transfers_success_only_once()
    {
        const ulong testHandle = 37;
        var late = new PairingAttempt();
        late.Start();
        Assert.Null(late.Release(closing: true));
        Assert.False(late.TryAttach(testHandle));
        Assert.Null(late.Active);

        var attempt = new PairingAttempt();
        attempt.Start();
        Assert.True(attempt.TryAttach(testHandle));
        Assert.True(attempt.TryConfirm());
        Assert.False(attempt.TryConfirm());
        Assert.Equal(testHandle, attempt.Release(closing: false));
        Assert.True(attempt.IsEditing);
        attempt.Start();
        Assert.True(attempt.TryAttach(testHandle));
        attempt.Complete();
        Assert.Null(attempt.Release(closing: true));
        Assert.Equal(testHandle, attempt.Result);
    }

    private static PairingState Read(string state) =>
        JsonSerializer
            .Deserialize(
                "{\"ok\":true,\"data\":" + state + "}",
                RappJsonContext.Default.NativeEnvelopePairingState
            )!
            .Data!;
}
