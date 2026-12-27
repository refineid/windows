// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Automation.Provider;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace StoreScreenshots;

internal sealed partial class CaptureApp
{
    // After capture use the actual row command on the offline example.
    // The sample paths are labels only. Removing a row never deletes a file.
    private static async Task CheckQueueAsync(Page page, Example example)
    {
        var list = (ItemsControl)page.FindName("DocumentPileList");
        var names = example.Documents;
        const int chosen = 1;
        var remove = RowControl<Button>(list.ContainerFromIndex(chosen));
        var peer = FrameworkElementAutomationPeer.CreatePeerForElement(remove);
        if (
            !peer.GetName().Contains(names[chosen], StringComparison.Ordinal)
            || peer.GetPattern(PatternInterface.Invoke) is not IInvokeProvider command
        )
        {
            throw new InvalidDataException("Missing accessible remove action");
        }

        var clicked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        remove.Click += (_, _) => clicked.TrySetResult();
        command.Invoke();
        await clicked.Task.WaitAsync(LayoutTimeout);
        list.UpdateLayout();
        var remaining = names.Where((_, index) => index != chosen).ToArray();
        if (list.Items.Count != remaining.Length)
        {
            throw new InvalidDataException("Wrong number of documents");
        }
        foreach (var (index, name) in remaining.Index())
        {
            var button = RowControl<Button>(list.ContainerFromIndex(index));
            if (
                !FrameworkElementAutomationPeer
                    .CreatePeerForElement(button)
                    .GetName()
                    .Contains(name, StringComparison.Ordinal)
            )
            {
                throw new InvalidDataException("Wrong document removed");
            }
        }
    }

    private static T RowControl<T>(DependencyObject row)
        where T : Control
    {
        static T? Find(DependencyObject element)
        {
            if (element is T control)
                return control;
            for (int i = 0; i < VisualTreeHelper.GetChildrenCount(element); i++)
            {
                if (Find(VisualTreeHelper.GetChild(element, i)) is { } child)
                    return child;
            }
            return null;
        }
        return Find(row) ?? throw new InvalidDataException("Missing row control");
    }
}
