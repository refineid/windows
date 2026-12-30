// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Security.Cryptography;
using System.Text;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Input;
using VirtualKey = Windows.System.VirtualKey;

internal sealed partial class TravelWindow
{
    private LocalTravelRead? localRead;
    private bool polling;

    private async void PollSource(DispatcherQueueTimer sender, object args)
    {
        if (this.polling)
        {
            return;
        }
        this.polling = true;
        try
        {
            _ = await this.CheckSourceAsync().ConfigureAwait(true);
        }
        finally
        {
            this.polling = false;
        }
    }

    private async Task<bool> CheckSourceAsync()
    {
        if (!this.active || this.source is not LocalTravelSource local)
        {
            return this.CheckScanner();
        }
        bool current = false;
        try
        {
            current = await Task.Run(() => NativeRappService.LocalCurrent(local))
                .ConfigureAwait(true);
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException)
        {
            // A missing inventory ends the selection.
        }
        if (this.active && !current)
        {
            this.Dismiss();
        }
        return this.active && current;
    }

    private void TravelCan_Changed(object sender, RoutedEventArgs args)
    {
        var input = this.TravelCan.Password;
        this.ReadButton.IsEnabled =
            input.Length == this.TravelCan.MaxLength && input.All(char.IsAsciiDigit);
    }

    private void TravelCan_KeyDown(object sender, KeyRoutedEventArgs args)
    {
        if (args.Key == VirtualKey.Enter && this.ReadButton.IsEnabled)
        {
            args.Handled = true;
            this.ReadLocal(sender, args);
        }
    }

    private async void ReadLocal(object sender, RoutedEventArgs args)
    {
        if (
            this.active
            && !this.reading
            && this.ReadButton.IsEnabled
            && this.source is LocalTravelSource local
        )
        {
            await this.ReadLocalAsync(local, Encoding.ASCII.GetBytes(this.TravelCan.Password))
                .ConfigureAwait(true);
        }
    }

    private async Task ReadLocalAsync(LocalTravelSource local, byte[] digits)
    {
        using var read = new LocalTravelRead();
        this.localRead = read;
        this.Status.Visibility = Visibility.Collapsed;
        this.SetReading(true);
        this.TravelCan.Password = string.Empty;
        this.CanPrompt.Visibility = Visibility.Collapsed;
        try
        {
            var fields = await Task.Run(() =>
                    NativeRappService.ReadLocalTravel(local, digits, read)
                )
                .ConfigureAwait(true);
            if (!read.Live || !await this.CheckSourceAsync().ConfigureAwait(true))
            {
                return;
            }
            this.ShowDetails(fields);
            this.ShowImage(TravelPart.Portrait, read.Portrait);
            if (fields.SignatureAvailable == true)
            {
                this.ShowImage(TravelPart.Signature, read.Signature);
            }
        }
        catch (NativeRappException error) when (this.active)
        {
            if (error.Code == "travel_changed")
            {
                this.Dismiss();
                return;
            }
            if (error.Code is "travel_pace" or "travel_can_required")
            {
                this.CanPrompt.Visibility = Visibility.Visible;
                _ = this.TravelCan.Focus(FocusState.Programmatic);
                if (error.Code == "travel_can_required")
                {
                    return;
                }
            }
            this.ShowMessage(
                error.Code switch
                {
                    "travel_pace" => "TravelCanError",
                    "travel_access" => "TravelUseNfc",
                    _ => "TravelFailed",
                }
            );
        }
        catch (Exception error)
            when (error
                    is NativeRappException
                        or System.IO.IOException
                        or ArgumentException
                        or System.Runtime.InteropServices.COMException
                        or DllNotFoundException
                        or EntryPointNotFoundException
            )
        {
            if (this.active)
            {
                this.ShowMessage("TravelFailed");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(digits);
            if (digits.Length != 0 && this.window.MonitorsSession)
            {
                this.window.MonitorLocalTravel();
            }
            this.localRead = null;
            this.SetReading(false);
            if (
                this.active
                && this.CanPrompt.Visibility == Visibility.Visible
                && this.Status.Visibility == Visibility.Visible
            )
            {
                CardWindowLayout.Place(this, this.window, this.Surface);
            }
        }
    }
}
