// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;

namespace StoreScreenshots;

internal sealed partial class CaptureApp
{
    // Use the packaged dialog in an offline test host with no RAPP library.
    // No complete code is entered and no phone is contacted.
    private static async Task CapturePairingAsync(Window window, string language)
    {
        var dialog = (ContentDialog)
            Activator.CreateInstance(
                Gui.GetType("RefineID.PairingDialog", true)!,
                DispatcherQueue.GetForCurrentThread(),
                TimeSpan.FromSeconds(1)
            )!;
        dialog.XamlRoot = window.Content.XamlRoot;
        var opened = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        dialog.Opened += (_, _) => opened.SetResult();
        var finished = dialog.ShowAsync();
        await opened.Task.WaitAsync(LayoutTimeout);
        var field = (TextBox)dialog.FindName("CodeBox");
        var status = (TextBlock)dialog.FindName("StatusText");
        if (!field.IsLoaded)
        {
            var loaded = new TaskCompletionSource(
                TaskCreationOptions.RunContinuationsAsynchronously
            );
            field.Loaded += (_, _) => loaded.TrySetResult();
            await loaded.Task.WaitAsync(LayoutTimeout);
        }
        var peer = FrameworkElementAutomationPeer.CreatePeerForElement(field);
        var label = language switch
        {
            "en-US" => "Pairing code",
            "fi-FI" => "Yhdistämiskoodi",
            "sv-SE" => "Parkopplingskod",
            "et-EE" => "Sidumiskood",
            _ => throw new ArgumentException("Unsupported language."),
        };
        if (
            peer is null
            || peer.GetAutomationControlType() != AutomationControlType.Edit
            || peer.GetName() != label
            || !Equals(field.Header, label)
            || status.Visibility != Visibility.Collapsed
            || field.ActualWidth <= 0
            || field.Opacity == 0
        )
        {
            throw new InvalidDataException("Pairing editor");
        }
        if (
            !Equals(FocusManager.GetFocusedElement(dialog.XamlRoot), field)
            || !Equals(FocusManager.FindFirstFocusableElement(dialog), field)
            || FocusManager.FindLastFocusableElement(dialog) is not Button cancel
            || !cancel.Focus(FocusState.Keyboard)
            || !field.Focus(FocusState.Keyboard)
        )
        {
            throw new InvalidOperationException("Pairing focus");
        }
        await WindowCapture.WaitForTransitionAsync();
        await WindowCapture.SaveAsync(window, language + ".png");
        await EditAsync(field, "ab");
        if (field.Text != "AB")
        {
            throw new InvalidDataException("Pairing case");
        }
        field.Text = "ab€cd";
        if (field.Text != "AB")
        {
            throw new InvalidDataException("Pairing invalid paste");
        }
        var message = FrameworkElementAutomationPeer.CreatePeerForElement(status);
        if (
            status.Visibility != Visibility.Visible
            || message?.GetLiveSetting() != AutomationLiveSetting.Polite
            || string.IsNullOrWhiteSpace(message.GetName())
        )
        {
            throw new InvalidDataException("Pairing status");
        }
        await EditAsync(field, "ab cd");
        if (field.Text != "AB CD" || status.Visibility != Visibility.Collapsed)
        {
            throw new InvalidDataException("Pairing correction");
        }
        dialog.Hide();
        await finished;
    }

    private static async Task EditAsync(TextBox field, string text)
    {
        var changed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void OnChange(object sender, TextChangedEventArgs args) => changed.TrySetResult();
        field.TextChanged += OnChange;
        field.Text = text;
        await changed.Task.WaitAsync(LayoutTimeout);
        field.TextChanged -= OnChange;
    }
}
