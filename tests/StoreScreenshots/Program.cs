// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.IO.Compression;
using System.Reflection;
using System.Text.Json;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Automation.Provider;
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

    private enum View
    {
        Queue,
        Empty,
        Pairing,
        Verification,
    }

    private const string Oversized = "RefineID-large.asice";
    private static View screen;
    private static string[] samples = [];

    [STAThread]
    public static void Main(string[] args)
    {
        string language = args.First();
        (screen, samples) = args.Skip(1).SingleOrDefault() switch
        {
            null or "Queue" => (View.Queue, Array.Empty<string>()),
            "Empty" => (View.Empty, Array.Empty<string>()),
            "Pairing" => (View.Pairing, Array.Empty<string>()),
            "Original" => (View.Verification, new[] { "RefineID-original.pdf" }),
            "Limits" => (View.Verification, new[] { Oversized, "RefineID-modified.pdf" }),
            "Modified" => (View.Verification, new[] { "RefineID-modified.pdf" }),
            "Batch" => (
                View.Verification,
                new[] { "RefineID-original.pdf", "RefineID-modified.pdf" }
            ),
            _ => throw new ArgumentException("Unknown example."),
        };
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
            if (screen == View.Verification)
            {
                await CaptureVerificationAsync(window, (Frame)root.FindName("RootFrame"), language);
                window.Close();
                return;
            }
            var content = Prepare(page, example);
            window.Activate();
            await WindowCapture.SizeAsync(window).WaitAsync(LayoutTimeout);
            if (
                content.ScrollableHeight > 0
                || page.FindName("DiagnosticsText") is not null
                || !string.IsNullOrEmpty(((TitleBar)root.FindName("AppTitleBar")).Subtitle)
                || ((TextBlock)page.FindName("IdentityLabelText")).Text != example.Person
                || ((ItemsControl)page.FindName("DocumentPileList")).Items.Count
                    != (screen == View.Empty ? 0 : example.Documents.Length)
                || (
                    screen != View.Empty
                    && (
                        !VisibleButton(page, "VerifyActionButton", example.Verify)
                        || !VisibleButton(page, "SignActionButton", example.Sign)
                    )
                )
            )
            {
                throw new InvalidOperationException("Unexpected language, layout or example data.");
            }
            if (screen == View.Empty)
            {
                CheckInvitation(page);
            }
            if (screen == View.Pairing)
            {
                await CapturePairingAsync(window, language);
            }
            else
            {
                await WindowCapture.SaveAsync(window, language + ".png");
                if (screen == View.Queue)
                {
                    await CheckQueueAsync(page, example);
                }
            }
            window.Close();
        }
        catch (Exception error)
        {
            Console.Error.WriteLine($"Capture stopped: {error.GetType().Name}");
            Environment.Exit(1);
        }
    }

    // Keep the synthetic archive small on disk. Core counts expanded metadata.
    private static void CreateOversizedArchive(string path)
    {
        const int MetadataLimit = 10 * 1024 * 1024;
        using var output = File.Open(path, FileMode.CreateNew, FileAccess.Write);
        using var archive = new ZipArchive(output, ZipArchiveMode.Create);
        using (var mime = archive.CreateEntry("mimetype", CompressionLevel.NoCompression).Open())
        {
            mime.Write("application/vnd.etsi.asic-e+zip"u8);
        }
        archive.CreateEntry("sample.txt");
        using var metadata = archive.CreateEntry("META-INF/signatures.xml").Open();
        metadata.Write(new byte[MetadataLimit + 1]);
    }

    // Only the checked-in sample PDFs and the synthetic archive enter the native verifier.
    private static async Task CaptureVerificationAsync(Window window, Frame frame, string language)
    {
        var verify = Gui.GetType("RefineID.LocalCardService", true)!
            .GetMethod("VerifyContainer", BindingFlags.Static | BindingFlags.NonPublic)!;
        Array files = Array.CreateInstance(verify.ReturnType, samples.Length);
        foreach (var (index, sample) in samples.Index())
        {
            var scratch = sample == Oversized ? Directory.CreateTempSubdirectory() : null;
            var path = Path.Combine(scratch?.FullName ?? AppContext.BaseDirectory, sample);
            try
            {
                if (scratch is not null)
                {
                    CreateOversizedArchive(path);
                }
                files.SetValue(verify.Invoke(null, [path]), index);
            }
            finally
            {
                if (scratch is not null)
                {
                    File.Delete(path);
                    scratch.Delete();
                }
            }
        }
        if (
            !frame.Navigate(
                Gui.GetType("RefineID.VerificationPage", true)!,
                files,
                new Microsoft.UI.Xaml.Media.Animation.SuppressNavigationTransitionInfo()
            )
        )
        {
            throw new InvalidOperationException("No verification page.");
        }
        window.Activate();
        await WindowCapture.SizeAsync(window).WaitAsync(LayoutTimeout);
        var page = (Page)frame.Content;
        var documents = (ItemsControl)page.FindName("Documents");
        var expectedHeading = language switch
        {
            "en-US" => "Signature verification",
            "fi-FI" => "Allekirjoitusten tarkastus",
            "sv-SE" => "Kontroll av underskrifter",
            "et-EE" => "Allkirjade kontroll",
            _ => throw new ArgumentException("Unsupported language."),
        };
        var bounds = documents
            .TransformToVisual(window.Content)
            .TransformBounds(
                new Windows.Foundation.Rect(0, 0, documents.ActualWidth, documents.ActualHeight)
            );
        if (
            bounds.Width <= 0
            || bounds.Left < 0
            || bounds.Right > window.Content.XamlRoot.Size.Width
        )
        {
            throw new InvalidOperationException("Results extend outside the window.");
        }
        if (
            ((TextBlock)page.FindName("Heading")).Text != expectedHeading
            || documents.Items.Count != samples.Length
        )
        {
            throw new InvalidOperationException("Unexpected verification language or file count.");
        }
        foreach (var (index, sample) in samples.Index())
        {
            var item = documents.Items[index];
            var expected = sample == "RefineID-original.pdf" ? "Indeterminate" : "NotValid";
            var result = item.GetType().GetProperty("Result", Members)?.GetValue(item);
            var row = RowControl<Expander>(documents.ContainerFromIndex(index));
            if (sample == Oversized)
            {
                string message = language switch
                {
                    "en-US" => "Document too large to verify",
                    "fi-FI" => "Asiakirja on liian suuri tarkastettavaksi",
                    "sv-SE" => "Dokumentet är för stort för att verifieras",
                    "et-EE" => "Dokument on kontrollimiseks liiga suur",
                    _ => throw new ArgumentException("Unsupported language."),
                };
                if (
                    result is not null
                    || row.Visibility != Visibility.Collapsed
                    || row.Parent is not StackPanel panel
                    || !panel
                        .Children.OfType<TextBlock>()
                        .Any(label =>
                            label.Visibility == Visibility.Visible
                            && label.ActualWidth > 0
                            && label.ActualHeight > 0
                            && !label.IsTextTrimmed
                            && label.Text == message
                        )
                )
                {
                    throw new InvalidOperationException(
                        "Expected a localized size limit without a verdict."
                    );
                }
                continue;
            }
            var peer = FrameworkElementAutomationPeer.CreatePeerForElement(row);
            var reason = item.GetType().GetProperty("Explanation")?.GetValue(item) as string;
            if (
                result?.ToString() != expected
                || row.IsExpanded
                || string.IsNullOrWhiteSpace(reason)
                || !peer.GetName().Contains(sample, StringComparison.Ordinal)
                || !peer.GetName().Contains(reason, StringComparison.Ordinal)
                || peer.GetPattern(PatternInterface.ExpandCollapse) is not IExpandCollapseProvider
            )
            {
                throw new InvalidOperationException("Missing verification summary or disclosure.");
            }
        }
        await WindowCapture.SaveAsync(window, language + ".png");
    }

    private static void CheckInvitation(Page page)
    {
        var drop = (Border)page.FindName("DocumentDropBox");
        var choose = (Button)page.FindName("ChooseDocumentsButton");
        var hint = (TextBlock)page.FindName("DropInvitationText");
        var top = hint.TransformToVisual(drop).TransformPoint(default).Y;
        var bottom =
            drop.ActualHeight
            - choose.TransformToVisual(drop).TransformPoint(default).Y
            - choose.ActualHeight;
        // Allow one device-independent pixel of layout rounding at fractional scale.
        if (choose.ActualHeight <= 0 || !choose.IsEnabled || Math.Abs(top - bottom) > 1)
        {
            throw new InvalidDataException("Unbalanced document invitation");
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
        if (screen == View.Empty)
        {
            type.GetMethod("RefreshUi", Members)!.Invoke(page, null);
        }
        else
        {
            type.GetMethod("AddDocuments", Members)!.Invoke(page, [example.Documents]);
        }
        var content = (ScrollViewer)page.FindName("ContentRoot");
        content.Visibility = Visibility.Visible;
        return content;
    }
}
