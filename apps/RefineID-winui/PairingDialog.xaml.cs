// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;

/// <summary>
/// One native editor owns the text and caret. Only a complete phone code starts discovery.
/// </summary>
internal sealed partial class PairingDialog : ContentDialog
{
    private readonly DispatcherQueueTimer timer;
    private readonly PairingAttempt attempt = new();

    public ulong? PairedHandle => this.attempt.Result;

    public PairingDialog(DispatcherQueue dispatcher, TimeSpan pollInterval)
    {
        this.InitializeComponent();

        this.timer = dispatcher.CreateTimer();
        this.timer.Interval = pollInterval;
        this.timer.Tick += this.OnPoll;

        this.Opened += (sender, args) => this.FocusCode();
        this.Closing += this.OnClosing;
    }

    private void CodeBox_BeforeTextChanging(TextBox sender, TextBoxBeforeTextChangingEventArgs args)
    {
        if (!this.attempt.IsEditing)
        {
            // The dialog clears the disabled field when a request starts.
            args.Cancel = args.NewText.Length != 0;
            return;
        }
        if (PairingEntry.Parse(args.NewText) is null)
        {
            args.Cancel = true;
            this.ShowStatus(Strings.Get("PairingInputError"));
        }
    }

    private void CodeBox_TextChanging(TextBox sender, TextBoxTextChangingEventArgs args)
    {
        // Only admitted ASCII reaches this point. Case conversion cannot move
        // a symbol or turn a rejected Unicode character into an accepted one.
        if (this.attempt.IsEditing && sender.Text.Any(char.IsAsciiLetterLower))
        {
            int start = sender.SelectionStart;
            int length = sender.SelectionLength;
            sender.Text = sender.Text.ToUpperInvariant();
            sender.Select(start, length);
        }
    }

    private async void CodeBox_TextChanged(object sender, TextChangedEventArgs args)
    {
        if (!this.attempt.IsEditing)
        {
            return;
        }

        if (PairingEntry.Parse(this.CodeBox.Text) is not { } entry)
        {
            this.ShowStatus(Strings.Get("PairingInputError"));
            return;
        }

        this.StatusText.Visibility = Visibility.Collapsed;
        if (PairingEntry.Complete.From(entry) is { } code)
        {
            await this.BeginAsync(code).ConfigureAwait(true);
        }
    }

    private void FocusCode() => _ = this.CodeBox.Focus(FocusState.Programmatic);

    /// <summary>Starts the pairing with `code`; the dialog stays open while it runs.</summary>
    private async Task BeginAsync(PairingEntry.Complete code)
    {
        this.attempt.Start();
        this.CodeBox.IsEnabled = false;
        this.ShowStatus(Strings.Get("PairingSearching"));
        BeginPairingResult begun;
        try
        {
            begun = await Task.Run(() => NativeRappService.BeginPairing(code)).ConfigureAwait(true);
        }
        catch (NativeRappException)
        {
            this.TakeNextCode(Strings.Get("PairingFailed"));
            return;
        }

        if (!this.attempt.TryAttach(begun.Handle))
        {
            CancelAndRelease(begun.Handle);
            return;
        }
        this.CodeBox.Text = string.Empty;
        this.WaitRing.IsActive = true;
        this.WaitRing.Visibility = Visibility.Visible;
        this.timer.Start();
    }

    /// <summary>
    /// A pairing that did not complete: says why under the code, lets go
    /// of the attempt, and takes the next code, as the Apple app does.
    /// </summary>
    private void TakeNextCode(string reason)
    {
        if (this.attempt.IsClosed)
        {
            return;
        }
        this.timer.Stop();
        this.WaitRing.IsActive = false;
        this.WaitRing.Visibility = Visibility.Collapsed;
        if (this.attempt.Release(closing: false) is ulong current)
        {
            NativeRappService.EndPairing(current);
        }

        this.CodeBox.IsEnabled = true;
        this.CodeBox.Text = string.Empty;
        this.ShowStatus(reason);
        this.FocusCode();
    }

    private void ShowStatus(string message)
    {
        if (this.StatusText.Visibility == Visibility.Visible && this.StatusText.Text == message)
        {
            return;
        }
        this.StatusText.Text = message;
        this.StatusText.Visibility = Visibility.Visible;
        if (AutomationPeer.ListenerExists(AutomationEvents.LiveRegionChanged))
        {
            FrameworkElementAutomationPeer
                .CreatePeerForElement(this.StatusText)
                .RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
        }
    }

    private void OnPoll(DispatcherQueueTimer sender, object args)
    {
        if (this.attempt.Active is not ulong current)
        {
            return;
        }

        PairingState state;
        try
        {
            state = NativeRappService.PollPairing(current);
        }
        catch (NativeRappException)
        {
            this.TakeNextCode(Strings.Get("PairingFailed"));
            return;
        }

        switch (state.State)
        {
            case PairingPhase.AwaitingConfirmation:
                this.AutoConfirm(current, state.Peer);
                break;
            case PairingPhase.Paired:
                this.attempt.Complete();
                this.timer.Stop();
                this.Hide();
                break;
            case PairingPhase.Denied:
                this.TakeNextCode(Strings.Get("PairingDenied"));
                break;
            case PairingPhase.Revoked:
                this.TakeNextCode(Strings.Get("PairingRevoked"));
                break;
            case PairingPhase.Cancelled:
                this.TakeNextCode(Strings.Get("PairingCancelled"));
                break;
            case PairingPhase.VersionMismatch:
                this.TakeNextCode(Strings.Get("PairingVersionMismatch"));
                break;
            case PairingPhase.ProtocolFailure:
                this.TakeNextCode(Strings.Get("PhoneCheckUpdates"));
                break;
            case PairingPhase.Failed:
                this.TakeNextCode(Strings.Get("PairingFailed"));
                break;
            case PairingPhase.Offer:
                break;
        }
    }

    private void AutoConfirm(ulong current, PairingPeer? peer)
    {
        if (!this.attempt.TryConfirm())
        {
            return;
        }

        // Typing the code the phone shows is the human's consent, and CPace
        // over that code authenticates the peer. Grant exactly what the peer
        // requested and let the protocol finish without a second manual
        // confirmation.
        try
        {
            NativeRappService.ConfirmPairing(current, []);
        }
        catch (NativeRappException)
        {
            this.TakeNextCode(Strings.Get("PairingFailed"));
            return;
        }

        if (peer is not null)
        {
            this.ShowStatus(peer.DisplayName);
        }
    }

    private void OnClosing(ContentDialog sender, ContentDialogClosingEventArgs args)
    {
        this.timer.Stop();
        this.timer.Tick -= this.OnPoll;
        if (this.attempt.Release(closing: true) is ulong current)
        {
            CancelAndRelease(current);
        }
        this.CodeBox.Text = string.Empty;
    }

    private static void CancelAndRelease(ulong current)
    {
        try
        {
            NativeRappService.CancelPairing(current);
        }
        catch (NativeRappException)
        {
            // Release the native registry entry even if cancellation failed.
        }
        finally
        {
            NativeRappService.EndPairing(current);
        }
    }
}
