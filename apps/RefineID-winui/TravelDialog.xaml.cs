// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Globalization;
using System.IO;
using System.Runtime.InteropServices.WindowsRuntime;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;

// The sheet owns one scanner observation. Discard its result on dismissal,
// loss of app activity or a change to the phone's authenticated report.
internal sealed partial class TravelDialog : ContentDialog
{
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    private readonly Window window;
    private readonly ulong handle;
    private readonly ulong ticket;
    private readonly DispatcherQueueTimer timer;
    private TravelDisclosure? details;
    private bool active;
    private bool reading;

    internal TravelDialog(Window window, ulong handle, ulong ticket, string? holder, TimeSpan poll)
    {
        this.InitializeComponent();
        this.window = window;
        this.handle = handle;
        this.ticket = ticket;
        this.timer = this.DispatcherQueue.CreateTimer();
        this.timer.Interval = poll;
        this.timer.Tick += (_, _) => this.CheckScanner();
        if (holder is not null)
        {
            this.Holder.Text = holder;
            this.Holder.Visibility = Visibility.Visible;
        }
        this.Opened += async (_, _) =>
        {
            if (GetForegroundWindow() != WinRT.Interop.WindowNative.GetWindowHandle(this.window))
            {
                this.Hide();
                return;
            }
            this.active = true;
            this.window.Activated += this.Activated;
            this.window.Closed += this.OnWindowClosed;
            this.timer.Start();
            await this.ReadAsync(TravelPart.Details).ConfigureAwait(true);
        };
        this.Closing += (_, _) => this.Clear();
    }

    private void Activated(object sender, WindowActivatedEventArgs args)
    {
        if (args.WindowActivationState == WindowActivationState.Deactivated)
        {
            this.Clear();
            this.Hide();
        }
    }

    private void OnWindowClosed(object sender, WindowEventArgs args) => this.Clear();

    private void Clear()
    {
        if (!this.active)
        {
            return;
        }
        this.active = false;
        this.window.Activated -= this.Activated;
        this.window.Closed -= this.OnWindowClosed;
        this.timer.Stop();
        if (this.reading)
        {
            NativeRappService.CancelTravel(this.handle, this.ticket);
        }
        this.details = null;
        this.Holder.Text = string.Empty;
        this.Fields.Children.Clear();
        this.Portrait.Source = null;
        this.Signature.Source = null;
    }

    private bool CheckScanner()
    {
        if (!this.active)
        {
            return false;
        }
        try
        {
            var scanner = NativeRappService.PollPairing(this.handle).Scanner;
            if (scanner?.Ticket == this.ticket)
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
        this.Clear();
        this.Hide();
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
        if (this.reading || !this.CheckScanner())
        {
            return;
        }
        this.Status.Visibility = Visibility.Collapsed;
        this.SetReading(true);
        try
        {
            using var result = new TravelPixels();
            var disclosure = await Task.Run(() =>
                    NativeRappService.ReadTravel(this.handle, this.ticket, part, result)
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
                    this.Hide();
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
        this.reading = busy;
        this.PortraitButton.IsEnabled = !busy;
        this.SignatureButton.IsEnabled = !busy;
        this.Meter.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        this.Meter.IsIndeterminate = true;
        this.CloseButtonText = Strings.Get(busy ? "CancelAction" : "TravelDialog/CloseButtonText");
    }

    private void ShowMessage(string key)
    {
        this.Status.Text = Strings.Get(key);
        this.Status.Visibility = Visibility.Visible;
    }

    private void ShowImage(TravelPart part, TravelPixels result)
    {
        var bitmap = new WriteableBitmap(result.Width, result.Height);
        using (var stream = bitmap.PixelBuffer.AsStream())
        {
            stream.Write(result.Pixels);
        }
        bitmap.Invalidate();
        bool portrait = part == TravelPart.Portrait;
        Image image = portrait ? this.Portrait : this.Signature;
        Button button = portrait ? this.PortraitButton : this.SignatureButton;
        AutomationProperties.SetName(image, button.Content.ToString());
        image.Source = bitmap;
        image.Visibility = Visibility.Visible;
        button.Visibility = Visibility.Collapsed;
    }

    private void ShowDetails(TravelDisclosure value)
    {
        this.details = value;
        this.Holder.Visibility = Visibility.Collapsed;
        this.Title = Strings.Get(
            value.Kind == TravelKind.Passport ? "TravelPassport" : "TravelIdentityCard"
        );
        if (value.SignatureAvailable != true)
        {
            this.SignatureButton.Visibility = Visibility.Collapsed;
            Grid.SetColumnSpan(this.PortraitButton, this.Media.ColumnDefinitions.Count);
            Grid.SetColumnSpan(this.Portrait, this.Media.ColumnDefinitions.Count);
        }
        this.Media.Visibility = Visibility.Visible;
        this.AddField("TravelSurname", value.Surname);
        this.AddField("TravelGivenNames", value.GivenNames);
        this.AddField("TravelBirth", value.Birth?.ToString("D", CultureInfo.CurrentCulture));
        this.AddField(
            "TravelSex",
            Strings.Get(
                value.Sex switch
                {
                    TravelSex.Female => "TravelFemale",
                    TravelSex.Male => "TravelMale",
                    _ => "TravelUnspecified",
                }
            )
        );
        this.AddField("TravelPersonalNumber", value.PersonalNumber);
        if (value.Nationality == value.Issuer)
        {
            this.AddField("TravelNationalityIssuer", value.Issuer);
        }
        else
        {
            this.AddField("TravelNationality", value.Nationality);
            this.AddField("TravelIssuer", value.Issuer);
        }
        this.AddField("TravelNumber", value.Number);
        this.AddField("TravelExpiry", value.Expiry?.ToString("D", CultureInfo.CurrentCulture));
        this.Fields.Visibility = Visibility.Visible;
    }

    private void AddField(string key, string? text)
    {
        if (text is null)
        {
            return;
        }
        int row = this.Fields.RowDefinitions.Count;
        this.Fields.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var caption = new TextBlock
        {
            Text = Strings.Get(key),
            TextWrapping = TextWrapping.Wrap,
            Foreground = (Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
        };
        var value = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap };
        AutomationProperties.SetLabeledBy(value, caption);
        Grid.SetRow(caption, row);
        Grid.SetRow(value, row);
        Grid.SetColumn(value, 1);
        this.Fields.Children.Add(caption);
        this.Fields.Children.Add(value);
    }
}
