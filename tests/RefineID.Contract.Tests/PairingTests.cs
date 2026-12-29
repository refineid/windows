// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID.Contract.Tests;

using System.Text.Json;
using Xunit;

public sealed class PairingTests
{
    [Theory]
    [InlineData("""{"state":"handshake_failed"}""")]
    [InlineData("""{"state":"protocol_failure"}""")]
    public void A_connection_failure_suggests_checking_both_versions(string response) =>
        Assert.Equal(PairingPhase.CheckUpdates, Read(response).State);

    [Theory]
    [InlineData("code_not_accepted", "PairingInputError")]
    [InlineData("phone_not_found", "PairingNotFound")]
    [InlineData("expired", "PairingExpired")]
    [InlineData("storage_unconfirmed", "PairingUnconfirmed")]
    [InlineData("store_unavailable", "PairingSaveFailed")]
    [InlineData("interrupted", "PairingFailed")]
    [InlineData("version_mismatch", "PairingVersionMismatch")]
    public void Pairing_failure_has_a_localized_reason(string state, string resource)
    {
        var result = Read($$"""{"state":"{{state}}","message":"untrusted native text"}""");
        Assert.Equal(resource, PairingNotice.For(result.State));
    }

    [Fact]
    public void The_remote_signing_request_carries_the_readers_exact_selection()
    {
        const string reply = """
            {"ok":true,"data":{"identity":{"display_name":"van MÄKI ÕIE  Liis-Anne"},
             "target":{"pair":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16],
             "authentication":[255,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31]}}}
            """;
        var type = RappJsonContext.Default.NativeEnvelopeCardReading;
        var reading = JsonSerializer.Deserialize(reply, type)!.Data!;
        Assert.Equal("van MÄKI ÕIE  Liis-Anne", reading.Identity!.DisplayName);
        using var stage = new PdfStagingFolder();
        var request = new SigningBatch(["sample.pdf"], reading.Target, stage);
        var message = JsonSerializer.SerializeToElement(
            request,
            RappJsonContext.Default.SigningBatch
        );
        Assert.Equal(stage.Location, message.GetProperty("pdf_folder").GetString());
        using var original = JsonDocument.Parse(reply);
        Assert.True(
            JsonElement.DeepEquals(
                original.RootElement.GetProperty("data").GetProperty("target"),
                message.GetProperty("target")
            )
        );
        Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize(
                reply.Replace("target", "missing", StringComparison.Ordinal),
                type
            )
        );
        Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize(reply.Replace("255", "256", StringComparison.Ordinal), type)
        );
    }

    // Example from the RAPP requester conformance tests.
    private const string Example = "7KX4M9";

    [Fact]
    public void Separators_and_case_only_affect_presentation()
    {
        PairingEntry typed = Assert.IsType<PairingEntry>(PairingEntry.Parse("7k x4-m9"));
        Assert.Equal(Example, PairingEntry.Complete.From(typed)?.Symbols);
        Assert.Null(PairingEntry.Complete.From(PairingEntry.Empty));
        Assert.Null(PairingEntry.Complete.From(PairingEntry.Parse("7K X4")!));
    }

    [Theory]
    [InlineData("7KX4M99")]
    [InlineData("7K!X4M9")]
    [InlineData("7KX4MI9")]
    [InlineData("7KX4M９")]
    [InlineData("7KX4M9€")]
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
    public void Arriving_identity_takes_the_row_without_rebinding_the_open_scan()
    {
        const ulong ticket = 7;
        var empty = Read("""{"state":"paired","scanner":{"ticket":7}}""");
        Assert.Equal(ticket, empty.ScannerAction);
        var arrived = Read(
            """{"state":"paired","displayed_card":"unselected","scanner":{"ticket":7}}"""
        );
        Assert.Null(arrived.ScannerAction);
        Assert.Equal(ticket, arrived.Scanner?.Ticket);
    }

    [Fact]
    public void Only_a_live_paired_card_can_offer_signing()
    {
        Assert.Equal(DisplayedCard.Unavailable, Read("""{"state":"paired"}""").Card);
        Assert.Equal(
            DisplayedCard.Present,
            Read("""{"state":"paired","displayed_card":"present"}""").Card
        );
        Assert.Equal(
            DisplayedCard.Signing,
            Read("""{"state":"paired","displayed_card":"signing"}""").Card
        );
        var revoked = Read("""{"state":"revoked","displayed_card":"unavailable"}""");
        Assert.Equal(PairingPhase.Revoked, revoked.State);
        Assert.Equal(DisplayedCard.Unavailable, revoked.Card);
        Assert.Throws<JsonException>(() =>
            Read("""{"state":"revoked","displayed_card":"signing"}""")
        );
        Assert.Throws<JsonException>(() =>
            Read("""{"state":"cancelled","displayed_card":"present"}""")
        );
        Assert.Throws<JsonException>(() => Read("""{"state":"paired","displayed_card":2}"""));
        Assert.Throws<JsonException>(() => Read("""{"state":"paired","displayed_card":"other"}"""));
    }

    [Fact]
    public void An_incompatible_offer_has_no_peer_to_confirm()
    {
        const string reply = """{"state":"version_mismatch"}""";
        Assert.Equal(PairingPhase.VersionMismatch, Read(reply).State);
        Assert.Throws<JsonException>(() =>
            Read("""{"state":"version_mismatch","peer":{"display_name":"Example"}}""")
        );
    }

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

    [Theory]
    [InlineData("version_mismatch", true, "PairingVersionMismatch")]
    [InlineData("protocol_failure", true, null)]
    [InlineData("protocol_failure", false, "PhoneCheckUpdates")]
    [InlineData("handshake_failed", false, "PhoneCheckUpdates")]
    [InlineData("handshake_failed", true, null)]
    [InlineData("session_failed", false, "PhoneConnectionFailed")]
    [InlineData("session_failed", true, null)]
    [InlineData("card_unavailable", false, "PhoneCardUnavailable")]
    [InlineData("denied", false, null)]
    public void Phone_errors_keep_discovery_separate_from_version_evidence(
        string code,
        bool quiet,
        string? resource
    ) => Assert.Equal(resource, PhoneNotice.ForFailure(code, quiet));
}
