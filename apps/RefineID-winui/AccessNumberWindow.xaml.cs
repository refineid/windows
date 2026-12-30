// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Security.Cryptography;
using System.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Input;
using VirtualKey = Windows.System.VirtualKey;

internal sealed partial class AccessNumberWindow : Window
{
    private readonly MainWindow owner;
    private readonly string reader;
    private readonly uint events;
    private readonly TaskCompletionSource<bool> completion = new(
        TaskCreationOptions.RunContinuationsAsynchronously
    );

    private AccessNumberWindow(MainWindow owner, string reader, uint events)
    {
        this.InitializeComponent();
        this.owner = owner;
        this.reader = reader;
        this.events = events;
        this.Title = Strings.Get("NfcWindowTitle");
        this.AppWindow.SetIcon("Assets/AppIcon.ico");
        this.Surface.Loaded += (_, _) => this.NumberBox.Focus(FocusState.Programmatic);
        this.Closed += (_, _) =>
        {
            owner.SessionChanged -= this.Close;
            owner.LocalReaderRemoved -= this.Close;
            owner.Closed -= this.OwnerClosed;
            this.NumberBox.Password = string.Empty;
            this.completion.TrySetResult(false);
        };
    }

    internal static Task<bool> ShowAsync(string reader, ReaderObservation? slot)
    {
        if (App.MainWindow is not MainWindow owner || slot is null || slot.Mute)
        {
            return Task.FromResult(false);
        }
        var window = new AccessNumberWindow(owner, reader, slot.Events);
        CardWindowLayout.Place(window, owner, window.Surface);
        owner.SessionChanged += window.Close;
        owner.LocalReaderRemoved += window.Close;
        owner.Closed += window.OwnerClosed;
        window.Activate();
        return window.completion.Task;
    }

    private void OwnerClosed(object sender, WindowEventArgs args) => this.Close();

    private void Dismiss(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        args.Handled = true;
        this.Close();
    }

    private void Changed(object sender, RoutedEventArgs args)
    {
        string input = this.NumberBox.Password;
        this.SaveButton.IsEnabled =
            input.Length == this.NumberBox.MaxLength && input.All(char.IsAsciiDigit);
    }

    private void KeyDown(object sender, KeyRoutedEventArgs args)
    {
        if (args.Key == VirtualKey.Enter && this.SaveButton.IsEnabled)
        {
            args.Handled = true;
            this.Save(sender, args);
        }
    }

    private async void Save(object sender, RoutedEventArgs args)
    {
        if (
            this.completion.Task.IsCompleted
            || !this.SaveButton.IsEnabled
            || this.WaitRing.IsActive
        )
        {
            return;
        }

        byte[] digits = Encoding.ASCII.GetBytes(this.NumberBox.Password);
        this.NumberBox.Password = string.Empty;
        this.NumberBox.IsEnabled = false;
        this.StatusText.Visibility = Visibility.Collapsed;
        this.SaveButton.Opacity = 0;
        this.WaitRing.IsActive = true;
        try
        {
            _ = await Task.Run(() =>
                    LocalCardService.PrimeContactless(this.reader, this.events, digits)
                )
                .ConfigureAwait(true);
            if (this.completion.TrySetResult(true))
            {
                this.Close();
            }
        }
        catch (NativeRappException error)
        {
            if (this.completion.Task.IsCompleted)
            {
                return;
            }
            if (error.Code == "card_changed")
            {
                this.Close();
                return;
            }
            this.WaitRing.IsActive = false;
            this.SaveButton.Opacity = 1;
            this.NumberBox.IsEnabled = true;
            this.StatusText.Text = Strings.Get(
                error.Code switch
                {
                    "invalid_can" => "TravelCanError",
                    "contactless_storage_failed" => "NfcStorageError",
                    _ => "UnexpectedOperationError",
                }
            );
            this.StatusText.Visibility = Visibility.Visible;
            CardWindowLayout.Place(this, this.owner, this.Surface);
            _ = this.NumberBox.Focus(FocusState.Programmatic);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(digits);
        }
    }
}
