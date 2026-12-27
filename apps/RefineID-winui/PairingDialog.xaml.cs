// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

/// <summary>
/// Takes the code the phone shows, as the phone shows it: three groups of
/// two, and a complete code starts the pairing at once. The dialog polls
/// the pairing's progress, confirms the offer once and reports
/// the paired handle. A pairing that does not complete says why under the
/// code and takes the next one.
/// </summary>
internal sealed partial class PairingDialog : ContentDialog
{
    /// <summary>
    /// What an empty group shows: two blanks the width of its symbols, so
    /// nothing reads as a code before one is typed.
    /// </summary>
    private const string EmptyGroup = "\u00A0\u00A0";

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
        this.Render(PairingEntry.Empty);
    }

    private TextBlock[] Groups => [this.Group0, this.Group1, this.Group2];

    private Border[] GroupLines => [this.Group0Line, this.Group1Line, this.Group2Line];

    private async void CodeBox_TextChanged(object sender, TextChangedEventArgs args)
    {
        if (!this.attempt.IsEditing)
        {
            return;
        }

        string typed = this.CodeBox.Text;
        if (PairingEntry.Parse(typed) is not { } entry)
        {
            this.CodeBox.Text = string.Empty;
            this.Render(PairingEntry.Empty);
            this.ShowStatus(Strings.Get("PairingInputError"));
            return;
        }
        if (!string.Equals(entry.Symbols, typed, StringComparison.Ordinal))
        {
            this.CodeBox.Text = entry.Symbols;
            this.CodeBox.SelectionStart = entry.Symbols.Length;
            return;
        }

        this.Render(entry);
        if (PairingEntry.Complete.From(entry) is { } code)
        {
            await this.BeginAsync(code).ConfigureAwait(true);
        }
    }

    private void Render(PairingEntry entry)
    {
        TextBlock[] groups = this.Groups;
        Border[] lines = this.GroupLines;
        for (int index = 0; index < groups.Length; index++)
        {
            string digits = entry.Group(index);
            bool typedGroup = digits.Length > 0;
            groups[index].Text = typedGroup ? digits : EmptyGroup;
            groups[index].Foreground = Brush(
                typedGroup ? "TextFillColorPrimaryBrush" : "TextFillColorSecondaryBrush"
            );
            bool typing = index == entry.ActiveGroup && !entry.IsComplete;
            lines[index].BorderBrush = Brush(
                typing ? "AccentFillColorDefaultBrush" : "ControlStrokeColorDefaultBrush"
            );
        }
    }

    /// <summary>A theme brush by name; a theme without it leaves the element's own.</summary>
    private static Brush? Brush(string key) =>
        Application.Current.Resources.TryGetValue(key, out object? resource)
        && resource is Brush brush
            ? brush
            : null;

    private void FocusCode() => _ = this.CodeBox.Focus(FocusState.Programmatic);

    /// <summary>Starts the pairing with `code`; the dialog stays open while it runs.</summary>
    private async Task BeginAsync(PairingEntry.Complete code)
    {
        this.attempt.Start();
        this.CodeBox.IsEnabled = false;
        this.StatusText.Visibility = Visibility.Collapsed;
        BeginPairingResult begun;
        try
        {
            begun = await Task.Run(() => NativeRappService.BeginPairing(code)).ConfigureAwait(true);
        }
        catch (NativeRappException error)
        {
            this.TakeNextCode(error.Message);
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

        this.ShowStatus(reason);
        this.CodeBox.IsEnabled = true;
        this.CodeBox.Text = string.Empty;
        this.Render(PairingEntry.Empty);
        this.FocusCode();
    }

    private void ShowStatus(string message)
    {
        this.StatusText.Text = message;
        this.StatusText.Visibility = Visibility.Visible;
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
        catch (NativeRappException error)
        {
            this.TakeNextCode(error.Message);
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
            case PairingPhase.Cancelled:
                this.TakeNextCode(Strings.Get("PairingCancelled"));
                break;
            case PairingPhase.Failed:
                this.TakeNextCode(state.Message ?? Strings.Get("PairingFailed"));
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
        catch (NativeRappException error)
        {
            this.TakeNextCode(error.Message);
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
        this.Render(PairingEntry.Empty);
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
