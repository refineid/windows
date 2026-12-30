// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID.Contract.Tests;

using System.Xml.Linq;
using Xunit;

public sealed class VerificationLayoutTests
{
    [Fact]
    public void Each_file_has_one_place_to_open_its_details()
    {
        var page = XDocument.Load(Path.Combine(Repository.App, "VerificationPage.xaml"));
        Assert.Single(page.Descendants(), element => element.Name.LocalName == "Expander");
    }

    [Theory]
    // Scale only the hidden content. Keep the top edge when it fits.
    [InlineData(50, 720, 0, 1440, 100, 1.5, 50, 870)]
    [InlineData(50, 480, 0, 1080, 11, 1.25, 50, 494)]
    // Shift up by the shortfall above a taskbar or on a monitor above the primary.
    [InlineData(300, 480, 0, 900, 200, 1, 220, 680)]
    [InlineData(-800, 720, -1080, 1040, 160, 1.5, -1000, 960)]
    // Long batches leave the remainder in the ScrollViewer.
    [InlineData(120, 600, 40, 1000, 10000000000, 2, 40, 1000)]
    public void Expanded_evidence_respects_the_current_work_area(
        int top,
        int height,
        int workTop,
        int workHeight,
        double overflow,
        double scale,
        int expectedTop,
        int expectedHeight
    ) =>
        Assert.Equal(
            new VerificationLayout(expectedTop, expectedHeight),
            VerificationLayout.Fit(top, height, workTop, workHeight, overflow, scale)
        );

    [Theory]
    [InlineData(50, 600, 0, 1000, 0, 1.5)]
    [InlineData(0, 1000, 0, 1000, 150, 1)]
    [InlineData(-100, 1200, 0, 1000, 150, 2)]
    public void No_move_when_details_fit_or_the_window_cannot_grow(
        int top,
        int height,
        int workTop,
        int workHeight,
        double overflow,
        double scale
    ) => Assert.Null(VerificationLayout.Fit(top, height, workTop, workHeight, overflow, scale));
}
