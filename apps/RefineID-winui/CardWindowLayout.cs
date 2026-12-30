// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Windows.Graphics;

internal static class CardWindowLayout
{
    private static readonly SizeInt32 ExpandedSize = new(420, 554);

    internal static void Place(
        Window child,
        MainWindow owner,
        FrameworkElement content,
        bool expanded = false
    )
    {
        var parent = owner.AppWindow;
        var area = DisplayArea.GetFromWindowId(parent.Id, DisplayAreaFallback.Nearest).WorkArea;
        double scale = owner.Content.XamlRoot.RasterizationScale;
        static int Centered(int origin, int extent, int length)
        {
            const int OpposingMargins = 2;
            return origin + (extent - length) / OpposingMargins;
        }

        int width = Math.Min(area.Width, (int)Math.Ceiling(ExpandedSize.Width * scale));
        int height = Math.Min(
            area.Height,
            expanded
                ? (int)Math.Ceiling(ExpandedSize.Height * scale)
                : PromptHeight(child, content, width, scale)
        );
        int x = Math.Clamp(
            Centered(parent.Position.X, parent.Size.Width, width),
            area.X,
            area.X + area.Width - width
        );
        int y = Math.Clamp(
            Centered(parent.Position.Y, parent.Size.Height, height),
            area.Y,
            area.Y + area.Height - height
        );
        child.AppWindow.MoveAndResize(new RectInt32(x, y, width, height));
    }

    private static int PromptHeight(Window child, FrameworkElement content, int width, double scale)
    {
        var outer = child.AppWindow.Size;
        var client = child.AppWindow.ClientSize;
        double available = Math.Max(0, width - (outer.Width - client.Width)) / scale;
        content.Measure(new Windows.Foundation.Size(available, double.PositiveInfinity));
        return (int)Math.Ceiling(content.DesiredSize.Height * scale) + outer.Height - client.Height;
    }
}
