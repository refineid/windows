// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Security.Cryptography;
using System.Text;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

internal sealed partial class TravelDialog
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
            this.Clear();
            this.Hide();
        }
        return this.active && current;
    }

    private void TravelCan_Changed(object sender, RoutedEventArgs args)
    {
        var input = this.TravelCan.Password;
        this.IsPrimaryButtonEnabled =
            input.Length == this.TravelCan.MaxLength && input.All(char.IsAsciiDigit);
    }

    private async void ReadLocal(ContentDialog sender, ContentDialogButtonClickEventArgs args)
    {
        args.Cancel = true;
        if (
            !this.active
            || this.reading
            || this.source is not LocalTravelSource local
            || !this.IsPrimaryButtonEnabled
        )
        {
            return;
        }

        using var read = new LocalTravelRead();
        this.localRead = read;
        this.Status.Visibility = Visibility.Collapsed;
        this.SetReading(true);
        byte[] digits = Encoding.ASCII.GetBytes(this.TravelCan.Password);
        this.TravelCan.Password = string.Empty;
        this.TravelCan.Visibility = Visibility.Collapsed;
        this.PrimaryButtonText = string.Empty;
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
                this.Clear();
                this.Hide();
                return;
            }
            if (error.Code == "travel_pace")
            {
                this.TravelCan.Visibility = Visibility.Visible;
                this.PrimaryButtonText = Strings.Get("TravelRead");
                _ = this.TravelCan.Focus(FocusState.Programmatic);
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
            this.localRead = null;
            this.SetReading(false);
        }
    }
}
