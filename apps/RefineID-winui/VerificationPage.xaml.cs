// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Diagnostics.CodeAnalysis;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

[SuppressMessage(
    "Performance",
    "CA1812:Avoid uninstantiated internal classes",
    Justification = "Instantiated by the root Frame through XAML type activation."
)]
internal sealed partial class VerificationPage : Page
{
    public VerificationPage()
    {
        this.InitializeComponent();
        this.Heading.Text = Strings.Get("DocumentVerifyTitle");
    }

    protected override void OnNavigatedTo(NavigationEventArgs args)
    {
        base.OnNavigatedTo(args);
        if (args.Parameter is VerifiedFile[] files)
        {
            this.Documents.ItemsSource = files
                .Select(file => new VerificationSummary(file, files.Length == 1))
                .ToArray();
        }
    }

    internal static Visibility ErrorVisibility(VerificationVerdict? verdict) =>
        verdict == VerificationVerdict.NotValid ? Visibility.Visible : Visibility.Collapsed;

    internal static Visibility SuccessVisibility(VerificationVerdict? verdict) =>
        verdict == VerificationVerdict.Valid ? Visibility.Visible : Visibility.Collapsed;
}
