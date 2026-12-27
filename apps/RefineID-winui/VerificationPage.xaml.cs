// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Graphics;

[SuppressMessage(
    "Performance",
    "CA1812:Avoid uninstantiated internal classes",
    Justification = "Instantiated by the root Frame through XAML type activation."
)]
internal sealed partial class VerificationPage : Page
{
    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowArranged(IntPtr window);

    private bool fittedDetails;
    private SizeInt32? initialSize;

    public VerificationPage()
    {
        this.InitializeComponent();
        this.Heading.Text = Strings.Get("DocumentVerifyTitle");
    }

    // Let the native Expander join layout before measuring. Grow once,
    // only if the user has left the window at its original size.
    private void Details_Expanding(Expander sender, ExpanderExpandingEventArgs args)
    {
        if (!this.fittedDetails)
        {
            this.DispatcherQueue.TryEnqueue(() => this.FitDetails(sender));
        }
    }

    private void FitDetails(Expander sender)
    {
        if (this.fittedDetails || !this.IsLoaded || !sender.IsExpanded || !sender.IsLoaded)
        {
            return;
        }

        this.fittedDetails = true;
        this.Results.UpdateLayout();
        var id = this.XamlRoot.ContentIslandEnvironment.AppWindowId;
        var window = AppWindow.GetFromWindowId(id);
        if (
            window?.Presenter
                is not OverlappedPresenter
                {
                    State: OverlappedPresenterState.Restored,
                    IsResizable: true
                }
            || IsWindowArranged(Win32Interop.GetWindowFromWindowId(id))
            || DisplayArea.GetFromWindowId(id, DisplayAreaFallback.Nearest) is not { } display
        )
        {
            return;
        }

        this.initialSize ??= window.Size;
        if (!this.initialSize.Value.Equals(window.Size))
        {
            return;
        }

        var area = display.WorkArea;
        var position = window.Position;
        var size = window.Size;
        // WorkArea is display-relative. AppWindow positions are desktop pixels.
        int top = display.OuterBounds.Y + area.Y;
        var bounds = VerificationLayout.Fit(
            position.Y,
            size.Height,
            top,
            area.Height,
            this.Results.ScrollableHeight,
            this.XamlRoot.RasterizationScale
        );
        if (bounds is { } fit)
        {
            window.MoveAndResize(new RectInt32(position.X, fit.Top, size.Width, fit.Height));
        }
        else
        {
            // The compact summary fit. Technical details can still need space.
            this.fittedDetails = false;
        }
    }

    protected override void OnNavigatedTo(NavigationEventArgs args)
    {
        base.OnNavigatedTo(args);
        if (args.Parameter is VerifiedFile[] files)
        {
            this.Documents.ItemsSource = files
                .Select(file => new VerificationSummary(file))
                .ToArray();
        }
    }
}
