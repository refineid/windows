// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Diagnostics.CodeAnalysis;
using Microsoft.UI.Xaml;

/// <summary>The requester application entry point: one window, one page.</summary>
[SuppressMessage(
    "Design",
    "CA1515:Consider making public types internal",
    Justification = "The WinUI XAML generator declares the application class as public."
)]
public partial class App : Application
{
    /// <summary>The one window, for the pickers that need its handle.</summary>
    internal static Window? MainWindow { get; private set; }

    public App()
    {
#if DEBUG
        this.UnhandledException += (sender, e) => DevErrorLog.Report("app crashed", e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (sender, e) =>
            DevErrorLog.Report(
                "app crashed",
                e.ExceptionObject is Exception error ? error.GetType().Name : "unknown"
            );
#endif
        this.InitializeComponent();
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        MainWindow = new MainWindow();
        MainWindow.Activate();
        _ = Task.Run(IssuerDirectory.RefreshAsync);
#if DEBUG
        DevErrorWindow.Start(MainWindow.AppWindow);
#endif
    }
}
