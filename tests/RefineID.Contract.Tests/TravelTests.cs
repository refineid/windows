// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID.Contract.Tests;

using System.Globalization;
using System.Text.Json;
using Xunit;

public sealed class TravelTests
{
    private static readonly DateOnly ExpectedExpiry = new(2032, 1, 2);

    [Fact]
    public void Same_reader_reinspects_on_power_up_or_reinsertion_only()
    {
        static ReaderList Scan(uint events, bool mute) =>
            new()
            {
                Readers = ["contact"],
                Observations = new() { ["contact"] = new(events, mute) },
            };
        const uint InitialInsertion = 1;
        const uint Removal = InitialInsertion + 1;
        const uint Reinsertion = Removal + 1;
        var idle = Scan(InitialInsertion, true);
        Assert.True(idle.SameSlots(Scan(InitialInsertion, true)));
        Assert.False(idle.SameSlots(Scan(InitialInsertion, false)));
        Assert.False(idle.SameSlots(Scan(Reinsertion, true)));
        Assert.False(idle.SameSlots(new ReaderList()));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Empty_slot_and_no_reader_remain_distinct_over_the_native_boundary(bool suggest)
    {
        string payload = suggest
            ? """{"readers":[],"suggest_remote_reader":true}"""
            : """{"readers":[],"suggest_remote_reader":false}""";
        var result = JsonSerializer.Deserialize<ReaderList>(payload);
        Assert.NotNull(result);
        Assert.Empty(result.Readers);
        Assert.Equal(suggest, result.SuggestRemoteReader);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Only_a_session_monitored_local_card_can_survive_a_window_switch(bool monitored)
    {
        var local = new LocalTravelSource("Reader", "SAMPLE", 0);
        var phone = new PhoneTravelSource(1, 1);
        Assert.Equal(monitored, local.CanStayOpenOnDeactivation(monitored));
        Assert.False(phone.CanStayOpenOnDeactivation(monitored));
    }

    [Fact]
    public void Local_travel_uses_the_selected_slot_even_when_the_reader_counter_is_zero()
    {
        var card = JsonSerializer
            .Deserialize(
                """
                {"ok":true,"data":{"reader":"Selected","serial":"SAMPLE","travel_events":0}}
                """,
                LocalCardJsonContext.Default.NativeEnvelopeLocalCardSnapshot
            )!
            .Data!;
        var source = Assert.IsType<LocalTravelSource>(card.Travel);
        Assert.Equal("Selected", source.Reader);
        Assert.Equal(card.Serial, source.Serial);
        Assert.Equal(0U, source.Events);
    }

    [Theory]
    [InlineData(null, false, false, "activated", "SAMPLE")]
    [InlineData(1, true, false, "activated", "SAMPLE")]
    [InlineData(1, false, true, "activated", "SAMPLE")]
    [InlineData(1, false, false, "unactivated", "SAMPLE")]
    [InlineData(1, false, false, "activated", "")]
    public void Local_travel_requires_a_bound_citizen_card(
        int? generation,
        bool organization,
        bool estonian,
        string state,
        string serial
    )
    {
        var card = new LocalCardSnapshot
        {
            Reader = "Selected",
            Serial = serial,
            ActivationState = state,
            TravelEvents = (uint?)generation,
            OrganizationCard = organization,
            EstonianCard = estonian,
        };
        Assert.Null(card.Travel);
    }

    private const string Document = """
        "document_type":"TD3","issuing_country":"UTO","document_number":"SAMPLE"
        """;
    private const string Holder = """
        ,"surname":"SAMPLE","sex":"X","nationality":"UTO","date_of_expiry":"2032-01-02","signature_available":true
        """;

    private static TravelDisclosure Read(string fields) =>
        JsonSerializer
            .Deserialize(
                "{\"ok\":true,\"data\":{" + fields + "}}",
                RappJsonContext.Default.NativeEnvelopeTravelDisclosure
            )!
            .Data!;

    [Fact]
    public void Image_export_uses_verified_surname_first_and_omits_document_identifiers()
    {
        var document = Read(Document + Holder + ""","given_names":"ÄNNE-LIISA McKay" """);
        Assert.Equal(
            "SAMPLE ÄNNE-LIISA McKay - Portrait.png",
            document.ExportName(TravelPart.Portrait)
        );
        Assert.Equal(
            "SAMPLE ÄNNE-LIISA McKay - Signature.png",
            document.ExportName(TravelPart.Signature)
        );
        Assert.Equal(
            "SAMPLE - Portrait.png",
            Read(Document + Holder).ExportName(TravelPart.Portrait)
        );
    }

    [Fact]
    public void Travel_heading_formats_chip_names_only_for_display()
    {
        var document = Read(Document + Holder + ""","given_names":"ÄNNE-LIISA McKay" """);
        Assert.Equal("Änne-Liisa McKay Sample", document.Heading);
        Assert.Equal("ÄNNE-LIISA McKay", document.GivenNames);
        Assert.Equal("Sample", Read(Document + Holder).Heading);
    }

    [Fact]
    public void Finnish_passport_summary_omits_redundant_country_and_personal_details()
    {
        var passport = Read((Document + Holder).Replace("UTO", "FIN", StringComparison.Ordinal));
        var summary = passport.Summary(CultureInfo.GetCultureInfo("fi-FI"));
        Assert.Equal([("TravelPassport", "SAMPLE"), ("TravelExpiry", "2.1.2032")], summary);
        Assert.Equal(
            ("TravelNationalityIssuer", "FIN"),
            passport.Summary(CultureInfo.GetCultureInfo("sv-SE")).First()
        );
    }

    [Fact]
    public void Identity_card_keeps_distinct_countries_and_uses_the_card_number()
    {
        var card = Read(
            Document.Replace("TD3", "TD1", StringComparison.Ordinal)
                + Holder.Replace("UTO", "EST", StringComparison.Ordinal)
        );
        var culture = CultureInfo.GetCultureInfo("et-EE");
        Assert.Equal(
            [
                ("TravelNationality", "EST"),
                ("TravelIssuer", "UTO"),
                ("TravelCardNumber", "SAMPLE"),
                ("TravelExpiry", ExpectedExpiry.ToString("d", culture)),
            ],
            card.Summary(culture)
        );
    }

    [Fact]
    public void Standalone_scanning_never_creates_a_signing_target()
    {
        const string standalone = """
            {"ok":true,"data":{"identity":null,"target":null,"scanner_only":true}}
            """;
        var type = RappJsonContext.Default.NativeEnvelopeCardReading;
        var card = JsonSerializer.Deserialize(standalone, type)!.Data!;
        Assert.True(card.ScannerOnly);
        Assert.Null(card.Target);
        Assert.Null(card.Identity);
        Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize(
                standalone.Replace(
                    "scanner_only\":true",
                    "scanner_only\":false",
                    StringComparison.Ordinal
                ),
                type
            )
        );
        Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize(
                standalone.Replace("identity\":null", "identity\":{}", StringComparison.Ordinal),
                type
            )
        );
    }

    [Theory]
    [InlineData("revoked", 9, 20)]
    [InlineData("cancelled", 9, 20)]
    [InlineData("paired", 0, 0)]
    [InlineData("paired", 1, 101)]
    public void Stale_or_malformed_scanner_offers_are_rejected(
        string state,
        int ticket,
        int progress
    )
    {
        string json = $$$"""
            {"ok":true,"data":{"state":"{{{state}}}","scanner":{"ticket":{{{ticket}}},"progress":{{{progress}}} } } }
            """;
        Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize(json, RappJsonContext.Default.NativeEnvelopePairingState)
        );
    }

    [Theory]
    [InlineData("TD1", "IdentityCard")]
    [InlineData("TD3", "Passport")]
    public void Images_must_match_the_selected_document(string format, string kind)
    {
        string key = Document.Replace("TD3", format, StringComparison.Ordinal);
        var details = Read(key + Holder);
        Assert.Equal(kind, details.Kind.ToString());
        Assert.Equal(TravelSex.Unspecified, details.Sex);
        Assert.Equal(ExpectedExpiry, details.Expiry);
        Assert.Null(details.GivenNames);
        var other = Read(key.Replace("SAMPLE", "OTHER", StringComparison.Ordinal));
        var issuer = Read(key.Replace("UTO", "FIN", StringComparison.Ordinal));
        var type = Read(
            key.Replace(format, format == "TD1" ? "TD3" : "TD1", StringComparison.Ordinal)
        );
        foreach (var mismatch in new[] { other, issuer, type, details })
        {
            Assert.Equal(
                MediaMatch.DifferentDocument,
                details.MatchMedia(mismatch, TravelPart.Portrait, true)
            );
            Assert.Equal(
                MediaMatch.DifferentDocument,
                details.MatchMedia(mismatch, TravelPart.Signature, false)
            );
        }
        Assert.Equal(MediaMatch.Selected, details.MatchMedia(Read(key), TravelPart.Portrait, true));
        Assert.Equal(
            MediaMatch.Selected,
            details.MatchMedia(Read(key), TravelPart.Signature, true)
        );
        Assert.Equal(
            MediaMatch.NoSignature,
            details.MatchMedia(Read(key), TravelPart.Signature, false)
        );
        Assert.Throws<ArgumentException>(() =>
            details.MatchMedia(Read(key), TravelPart.Portrait, false)
        );
    }

    [Fact]
    public void Only_details_carry_signature_availability()
    {
        Assert.True(Read(Document + Holder).SignatureAvailable);
        Assert.False(
            Read(
                Document + Holder.Replace("true", "false", StringComparison.Ordinal)
            ).SignatureAvailable
        );
        Assert.Null(Read(Document).SignatureAvailable);
        Assert.Throws<JsonException>(() => Read(Document + ",\"signature_available\":true"));
        Assert.Throws<JsonException>(() =>
            Read(Document + Holder.Replace("true", "null", StringComparison.Ordinal))
        );
    }

    [Theory]
    [InlineData("signature_available", "missing")]
    [InlineData("TD3", "TD2")]
    [InlineData("2032-01-02", "2031-02-29")]
    [InlineData("surname", "missing")]
    [InlineData("sex", "missing")]
    [InlineData("issuing_country", "missing")]
    [InlineData("document_number", "missing")]
    public void No_partial_document_is_displayed(string key, string replacement)
    {
        Assert.Throws<JsonException>(() =>
            Read((Document + Holder).Replace(key, replacement, StringComparison.Ordinal))
        );
    }
}
