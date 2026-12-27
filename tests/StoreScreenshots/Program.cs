// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Reflection;
using System.Text.Json;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.Windows.Globalization;

namespace StoreScreenshots;

internal sealed record Example(string Person, string Verify, string Sign, string[] Documents)
{
    internal static Example For(string locale) =>
        locale switch
        {
            "en-US" => new(
                "Alex Example",
                "Verify…",
                "Sign…",
                [
                    "Service agreement.pdf",
                    "Appendix 1 – Scope of work.pdf",
                    "Appendix 2 – Schedule.pdf",
                    "Appendix 3 – Budget.pdf",
                    "Appendix 4 – Terms of service.pdf",
                ]
            ),
            "fi-FI" => new(
                "Aino Esimerkki",
                "Tarkasta…",
                "Allekirjoita…",
                [
                    "Palvelusopimus.pdf",
                    "Liite 1 – Työn kuvaus.pdf",
                    "Liite 2 – Aikataulu.pdf",
                    "Liite 3 – Kustannusarvio.pdf",
                    "Liite 4 – Palveluehdot.pdf",
                ]
            ),
            "sv-SE" => new(
                "Anna Exempel",
                "Granska…",
                "Underteckna…",
                [
                    "Tjänsteavtal.pdf",
                    "Bilaga 1 – Uppdragsbeskrivning.pdf",
                    "Bilaga 2 – Tidsplan.pdf",
                    "Bilaga 3 – Kostnadsförslag.pdf",
                    "Bilaga 4 – Avtalsvillkor.pdf",
                ]
            ),
            "et-EE" => new(
                "Mari Näidis",
                "Kontrolli…",
                "Allkirjasta…",
                [
                    "Teenusleping.pdf",
                    "Lisa 1 – Töö kirjeldus.pdf",
                    "Lisa 2 – Ajakava.pdf",
                    "Lisa 3 – Eelarve.pdf",
                    "Lisa 4 – Teenuse tingimused.pdf",
                ]
            ),
            _ => throw new ArgumentException("Unsupported Store language."),
        };
}

// Test process only. The desktop app and Store package do not reference this assembly.
internal sealed partial class CaptureApp : RefineID.App
{
    private static readonly Assembly Gui = typeof(RefineID.App).Assembly;
    private const BindingFlags Members = BindingFlags.Instance | BindingFlags.NonPublic;
    private static readonly TimeSpan LayoutTimeout = TimeSpan.FromSeconds(10);
    private Window? window;

    [STAThread]
    public static void Main(string[] args)
    {
        string language = args.Single();
        Example.For(language);
        WinRT.ComWrappersSupport.InitializeComWrappers();
        CultureInfo.CurrentUICulture = CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(
            language
        );
        ApplicationLanguages.PrimaryLanguageOverride = language;
        Application.Start(context =>
        {
            SynchronizationContext.SetSynchronizationContext(
                new DispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread())
            );
            _ = new CaptureApp();
        });
    }

    protected override async void OnLaunched(LaunchActivatedEventArgs args)
    {
        try
        {
            var language = CultureInfo.CurrentUICulture.Name;
            var example = Example.For(language);
            window = (Window)Activator.CreateInstance(Gui.GetType("RefineID.MainWindow", true)!)!;
            var root = (Grid)window.Content;
            var page = (Page)((Frame)root.FindName("RootFrame")).Content;
            root.IsHitTestVisible = false;
            var content = Prepare(page, example);
            window.Activate();
            await WindowCapture.SizeAsync(window).WaitAsync(LayoutTimeout);
            if (
                content.ScrollableHeight > 0
                || ((TextBlock)page.FindName("IdentityLabelText")).Text != example.Person
                || ((StackPanel)page.FindName("DocumentPileList")).Children.Count
                    != example.Documents.Length
                || !VisibleButton(page, "VerifyActionButton", example.Verify)
                || !VisibleButton(page, "SignActionButton", example.Sign)
            )
            {
                throw new InvalidOperationException("Unexpected language, layout or example data.");
            }
            await WindowCapture.SaveAsync(window, language + ".png");
            window.Close();
        }
        catch (Exception error)
        {
            Console.Error.WriteLine($"Capture stopped: {error.GetType().Name}");
            Environment.Exit(1);
        }
    }

    private static bool VisibleButton(Page page, string id, string label) =>
        page.FindName(id)
            is Button { IsEnabled: true, ActualWidth: > 0, Visibility: Visibility.Visible } button
        && Equals(button.Content, label);

    private static ScrollViewer Prepare(Page page, Example example)
    {
        // Use the real window, resources, document queue and rendering code. Disconnect
        // live discovery before activation so readers, pairing and firewall setup never run.
        if (page.IsLoaded)
        {
            throw new InvalidOperationException("The view was already loaded.");
        }
        var type = page.GetType();
        var load = type.GetMethod("OnLoaded", Members)!.CreateDelegate<RoutedEventHandler>(page);
        page.Loaded -= load;
        var local = type.GetField("localCard", Members)!;
        var model = new
        {
            person = example.Person,
            serial = "example",
            activation_state = "activated",
            pin2 = new { state = "ready" },
        };
        local.SetValue(
            page,
            JsonSerializer.Deserialize(JsonSerializer.Serialize(model), local.FieldType)
        );
        type.GetMethod("AddDocuments", Members)!.Invoke(page, [example.Documents]);
        var content = (ScrollViewer)page.FindName("ContentRoot");
        content.Visibility = Visibility.Visible;
        return content;
    }
}
