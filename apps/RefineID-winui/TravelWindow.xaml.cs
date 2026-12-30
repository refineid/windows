// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Globalization;
using System.IO;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.Graphics;

// The selected card or scanner must remain available for the life of the view.
internal sealed partial class TravelWindow : Window
{
    private static readonly SizeInt32 ExpandedSize = new(420, 554);
    private const double DetailVerticalMargin = 6;

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    private readonly MainWindow window;
    private readonly TravelSource source;
    private readonly DispatcherQueueTimer timer;
    private TravelDisclosure? details;
    private bool active;
    private bool reading;

    private bool KeepOpenOnDeactivation =>
        this.source.CanStayOpenOnDeactivation(this.window.MonitorsSession);

    internal TravelWindow(
        MainWindow window,
        TravelSource source,
        string? holder,
        TimeSpan poll,
        Action<string> exportError
    )
    {
        this.InitializeComponent();
        this.window = window;
        this.exportError = exportError;
        this.source = source;
        this.timer = this.DispatcherQueue.CreateTimer();
        this.timer.Interval = poll;
        this.timer.Tick += this.PollSource;
        this.Title = Strings.Get(source is LocalTravelSource ? "LocalTravelTitle" : "TravelTitle");
        this.AppWindow.SetIcon("Assets/AppIcon.ico");
        this.ReadButton.Content = Strings.Get("TravelRead");
        if (holder is not null)
        {
            this.Holder.Text = holder;
            this.Holder.Visibility = Visibility.Visible;
        }
        this.Closed += (_, _) =>
        {
            this.Clear();
            this.closed.TrySetResult();
        };
    }

    private readonly TaskCompletionSource closed = new(
        TaskCreationOptions.RunContinuationsAsynchronously
    );

    internal Task ShowAsync()
    {
        this.active = true;
        this.window.SessionChanged += this.Dismiss;
        if (this.source is LocalTravelSource)
        {
            this.window.LocalReaderRemoved += this.Dismiss;
        }
        this.window.Closed += this.OnWindowClosed;
        this.Activated += this.OnActivation;
        this.Surface.Loaded += this.Open;
        this.Place(expanded: this.source is PhoneTravelSource);
        this.CanPrompt.Visibility = Visibility.Collapsed;
        this.Activate();
        return this.closed.Task;
    }

    private void Place(bool expanded)
    {
        var parent = this.window.AppWindow;
        var area = DisplayArea.GetFromWindowId(parent.Id, DisplayAreaFallback.Nearest).WorkArea;
        double scale = this.window.Content.XamlRoot.RasterizationScale;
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
                : this.PromptHeight(width, scale)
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
        this.AppWindow.MoveAndResize(new RectInt32(x, y, width, height));
    }

    private int PromptHeight(int width, double scale)
    {
        var outer = this.AppWindow.Size;
        var client = this.AppWindow.ClientSize;
        double available = Math.Max(0, width - (outer.Width - client.Width)) / scale;
        this.Surface.Measure(new Windows.Foundation.Size(available, double.PositiveInfinity));
        return (int)Math.Ceiling(this.Surface.DesiredSize.Height * scale)
            + outer.Height
            - client.Height;
    }

    private async void Open(object sender, RoutedEventArgs args)
    {
        this.Surface.Loaded -= this.Open;
        if (!this.active)
        {
            return;
        }
        if (
            !this.KeepOpenOnDeactivation
            && GetForegroundWindow() != WinRT.Interop.WindowNative.GetWindowHandle(this)
        )
        {
            this.Dismiss();
            return;
        }
        this.ThemeChanged(this.Surface, EventArgs.Empty);
        this.timer.Start();
        if (this.source is LocalTravelSource local)
        {
            await this.ReadLocalAsync(local, []).ConfigureAwait(true);
        }
        else
        {
            await this.ReadAsync(TravelPart.Details).ConfigureAwait(true);
        }
    }

    private void Escape_Invoked(
        KeyboardAccelerator sender,
        KeyboardAcceleratorInvokedEventArgs args
    )
    {
        args.Handled = true;
        this.Dismiss();
    }

    private void OnActivation(object sender, WindowActivatedEventArgs args)
    {
        if (
            !this.KeepOpenOnDeactivation
            && args.WindowActivationState == WindowActivationState.Deactivated
        )
        {
            this.Dismiss();
        }
    }

    private void Dismiss()
    {
        if (this.active)
        {
            this.Clear();
            this.Close();
        }
    }

    private void OnWindowClosed(object sender, WindowEventArgs args) => this.Dismiss();

    private void Clear()
    {
        if (!this.active)
        {
            return;
        }
        this.active = false;
        this.encoding?.Cancel();
        this.window.SessionChanged -= this.Dismiss;
        this.window.LocalReaderRemoved -= this.Dismiss;
        this.Activated -= this.OnActivation;
        this.Surface.Loaded -= this.Open;
        this.timer.Tick -= this.PollSource;
        this.window.Closed -= this.OnWindowClosed;
        this.timer.Stop();
        this.localRead?.Cancel();
        if (this.source is LocalTravelSource && !this.window.MonitorsSession)
        {
            NativeRappService.ClearLocalTravel();
        }
        this.ClearImages();
        this.TravelCan.Password = string.Empty;
        if (this.reading && this.source is PhoneTravelSource phone)
        {
            NativeRappService.CancelTravel(phone.Handle, phone.Ticket);
        }
        this.details = null;
        this.Holder.Text = string.Empty;
        this.Fields.Children.Clear();
        this.PortraitButton.Content = null;
        this.SignatureButton.Content = null;
    }

    private bool CheckScanner()
    {
        if (!this.active)
        {
            return false;
        }
        if (this.source is not PhoneTravelSource phone)
        {
            return true;
        }
        try
        {
            var scanner = NativeRappService.PollPairing(phone.Handle).Scanner;
            if (scanner?.Ticket == phone.Ticket)
            {
                if (this.reading && scanner.Progress is byte progress)
                {
                    this.Meter.IsIndeterminate = false;
                    this.Meter.Value = progress;
                }
                return true;
            }
        }
        catch (NativeRappException)
        {
            // A missing report ends the selection even if the same phone returns.
        }
        this.Dismiss();
        return false;
    }

    private async void Media_Click(object sender, RoutedEventArgs args)
    {
        var part = ReferenceEquals(sender, this.PortraitButton)
            ? TravelPart.Portrait
            : TravelPart.Signature;
        await this.ReadAsync(part).ConfigureAwait(true);
    }

    private async Task ReadAsync(TravelPart part)
    {
        if (
            this.source is not PhoneTravelSource phone
            || this.reading
            || this.encoding is not null
            || !this.CheckScanner()
        )
        {
            return;
        }
        this.Status.Visibility = Visibility.Collapsed;
        this.SetReading(true);
        try
        {
            using var result = new TravelPixels();
            var disclosure = await Task.Run(() =>
                    NativeRappService.ReadTravel(phone.Handle, phone.Ticket, part, result)
                )
                .ConfigureAwait(true);
            if (!this.CheckScanner())
            {
                return;
            }
            if (part == TravelPart.Details)
            {
                this.ShowDetails(disclosure);
            }
            else
            {
                switch (this.details?.MatchMedia(disclosure, part, result.Pixels.Length > 0))
                {
                    case MediaMatch.Selected:
                        this.ShowImage(part, result);
                        break;
                    case MediaMatch.NoSignature:
                        this.ShowMessage("TravelNoSignature");
                        break;
                    default:
                        this.ShowMessage("TravelDifferent");
                        break;
                }
            }
        }
        catch (NativeRappException error)
        {
            if (this.CheckScanner())
            {
                if (error.Code != "cancelled")
                {
                    this.ShowMessage("TravelFailed");
                }
                else if (part == TravelPart.Details)
                {
                    this.Dismiss();
                }
            }
        }
        catch (Exception error)
            when (error
                    is IOException
                        or ArgumentException
                        or System.Runtime.InteropServices.COMException
            )
        {
            this.ShowMessage("TravelFailed");
        }
        finally
        {
            this.SetReading(false);
        }
    }

    private void SetReading(bool busy)
    {
        if (!this.active)
        {
            return;
        }
        this.reading = busy;
        this.PortraitButton.IsEnabled = !busy && this.encoding is null;
        this.SignatureButton.IsEnabled = !busy && this.encoding is null;
        this.Meter.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        this.Meter.IsIndeterminate = true;
    }

    private void ShowMessage(string key)
    {
        if (!this.active)
        {
            return;
        }
        this.Status.Text = Strings.Get(key);
        this.Status.Visibility = Visibility.Visible;
    }

    private void ShowDetails(TravelDisclosure value)
    {
        if (this.source is LocalTravelSource)
        {
            this.Place(expanded: true);
        }
        this.details = value;
        this.Holder.Text = value.Heading;
        this.Holder.Visibility = Visibility.Visible;
        this.SignatureButton.Visibility =
            value.SignatureAvailable == true ? Visibility.Visible : Visibility.Collapsed;
        this.Media.Visibility = Visibility.Visible;
        foreach (var (label, text) in value.Summary(CultureInfo.CurrentCulture))
        {
            this.AddField(label, text);
        }
        this.Summary.Visibility = Visibility.Visible;
    }

    private void AddField(string key, string text)
    {
        int row = this.Fields.RowDefinitions.Count;
        this.Fields.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        if (row > 0)
        {
            var line = new Border
            {
                Background = (Brush)Application.Current.Resources["DividerStrokeColorDefaultBrush"],
                Height = 1,
                VerticalAlignment = VerticalAlignment.Top,
            };
            Grid.SetRow(line, row);
            Grid.SetColumnSpan(line, this.Fields.ColumnDefinitions.Count);
            this.Fields.Children.Add(line);
        }
        var caption = new TextBlock
        {
            Text = Strings.Get(key),
            TextWrapping = TextWrapping.Wrap,
            Foreground = (Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
        };
        var value = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap };
        value.TextAlignment = TextAlignment.Right;
        caption.VerticalAlignment = value.VerticalAlignment = VerticalAlignment.Center;
        caption.Margin = value.Margin = new Thickness(
            0,
            DetailVerticalMargin,
            0,
            DetailVerticalMargin
        );
        AutomationProperties.SetLabeledBy(value, caption);
        Grid.SetRow(caption, row);
        Grid.SetRow(value, row);
        Grid.SetColumn(value, 1);
        this.Fields.Children.Add(caption);
        this.Fields.Children.Add(value);
    }
}
