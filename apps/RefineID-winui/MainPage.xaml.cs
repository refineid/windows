// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.UI;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using Windows.Storage.Pickers;
using Windows.UI;
using WinRT.Interop;
using AppPickers = Microsoft.Windows.Storage.Pickers;

/// <summary>A queue row always names the same document for display and removal.</summary>
internal sealed class QueuedDocument
{
    internal QueuedDocument(string filePath)
    {
        this.FilePath = filePath;
        string name = Path.GetFileName(filePath);
        this.FileName = string.IsNullOrEmpty(name) ? filePath : name;
        this.RemoveLabel = Strings.Format("RemoveDocumentFormat", this.FileName);
    }

    public string FilePath { get; }
    public string FileName { get; }
    public string RemoveLabel { get; }
}

/// <summary>Local and remote identity, document queue, verification and signing.</summary>
[SuppressMessage(
    "Performance",
    "CA1812:Avoid uninstantiated internal classes",
    Justification = "Instantiated by the root Frame through XAML type activation."
)]
internal sealed partial class MainPage : Page
{
    private const int DefaultEstonianPin2MinLength = 5;
    private const int DefaultFineidPin2MinLength = 6;
    private const int DefaultPin2MaxLength = 12;
    private const double DropHighlightThickness = 2;
    private const double PinFieldWidth = 240;
    private const double PinDialogSpacing = 8;

    private const int OutcomeAutoClearSeconds = 3;

    /// <summary>Pairing-state poll cadence.</summary>
    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(700);

    /// <summary>How long a card that could not be read is left alone.</summary>
    private static readonly TimeSpan RetryInterval = TimeSpan.FromSeconds(30);

    private readonly DriverDownload? driverDownload = DriverDownload.ForThisComputer();

    private static readonly SolidColorBrush OrangeNoticeBrush = new(
        Color.FromArgb(0xFF, 0xD9, 0x77, 0x06)
    );

    private static readonly SolidColorBrush FallbackTextBrush = new(Microsoft.UI.Colors.Black);

    private readonly DispatcherQueue dispatcher;
    private readonly DispatcherTimer cardPollTimer;
    private readonly List<string> queuedDocuments = [];

    private LocalCardSnapshot? localCard;
    private RemoteIdentity? remoteIdentity;
    private string? contactlessReaderWithoutCan;
    private bool hasPairing;
    private ReaderList inventory = new();
    private bool cardUnresponsive;
    private TravelWindow? travelWindow;
    private ulong? readingGeneration;
    private string? selectedReader;
    private bool started;
    private bool isLoaded;
    private bool updatingFormat;
    private bool documentBusy;
    private bool modalDialogOpen;
    private bool checkingLocalCard;
    private bool pendingReinspection;
    private ulong inspectionGeneration;
    private ulong pairingGeneration;
    private IReadOnlyList<string>? inspectedReaders;
    private DateTimeOffset? retryAt;
    private string? autoOpenedCardKey;
    private string? pin2ChangeRequiredCardKey;
    private ContentDialog? activePinPromptDialog;
    private PasswordBox? activePinPromptBox;
    private DocumentFormat selectedFormat = DocumentFormat.Pades;
    private ulong batchRevision;
    private string? pendingFailure;
    private string? pendingOutcome;
    private CancellationTokenSource? outcomeClearCts;

    public MainPage()
    {
        this.InitializeComponent();
        if (this.driverDownload is { IsSignedRelease: true })
        {
            this.GetDriversButton.Content = Strings.Get("DownloadSignedDriver");
        }

        this.dispatcher = DispatcherQueue.GetForCurrentThread();
        this.cardPollTimer = new DispatcherTimer { Interval = ReaderList.PollInterval };
        this.cardPollTimer.Tick += (s, e) => this.CheckLocalCard();
        this.Loaded += this.OnLoaded;
        this.Unloaded += this.OnUnloaded;
        this.RefreshUi();
    }

#if DEBUG
    private const string AutoPairArgument = "--pair";
#endif

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "An exception leaving an async void Loaded handler terminates the process; failures surface cleanly in the UI."
    )]
    private async void OnLoaded(object sender, RoutedEventArgs args)
    {
        this.isLoaded = true;
        this.inspectedReaders = null;
        bool firstLoad = !this.started;
        this.started = true;
        try
        {
            await this.CheckLocalCardAsync().ConfigureAwait(true);
            if (firstLoad)
            {
                _ = Task.Run(DisableLegacyFirewallRuleSafely);
                this.ShowDriverLaneHintIfNeeded();
                bool quiet = true;
#if DEBUG
                quiet = !Array.Exists(
                    Environment.GetCommandLineArgs(),
                    argument => argument == AutoPairArgument
                );
#endif
                await this.RunRemoteCardAsync(quiet).ConfigureAwait(true);
            }
            else if (this.hasPairing)
            {
                await this.RunRemoteCardAsync(quiet: true).ConfigureAwait(true);
            }
        }
        catch (Exception error)
        {
            this.ReportUnexpectedFailure("load main page failed", error);
        }
        finally
        {
            if (this.isLoaded && ReferenceEquals(this.Frame.Content, this))
            {
                this.ContentRoot.Visibility = Visibility.Visible;
                this.cardPollTimer.Start();
            }
        }
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "Background legacy firewall cleanup is best-effort and must never leave an unobserved task exception."
    )]
    private static void DisableLegacyFirewallRuleSafely()
    {
        try
        {
            FirewallService.DisableLegacyRule();
        }
        catch (Exception)
        {
            // Best-effort legacy rule cleanup.
        }
    }

    private void OnUnloaded(object sender, RoutedEventArgs args)
    {
        this.isLoaded = false;
        this.travelWindow?.Close();
        this.pairingGeneration++;
        this.ReleaseRemoteIdentity();
        this.inspectionGeneration++;
        this.cardPollTimer.Stop();
        this.CancelOutcomeAutoClear();
        this.AbortActivePinPrompt();
    }

    protected override void OnNavigatedTo(Microsoft.UI.Xaml.Navigation.NavigationEventArgs args)
    {
        base.OnNavigatedTo(args);
        // Reports include signer names and are snapshots, not navigable history.
        if (
            args.NavigationMode == Microsoft.UI.Xaml.Navigation.NavigationMode.Back
            && this.Frame.ForwardStack.FirstOrDefault()?.SourcePageType == typeof(VerificationPage)
        )
        {
            this.Frame.ForwardStack.Clear();
        }
        if (this.started)
        {
            this.ContentRoot.Visibility = Visibility.Visible;
        }
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "An exception leaving an async void click handler terminates the process; errors are surfaced in the status bar."
    )]
    private async void Pins_Click(object sender, RoutedEventArgs args)
    {
        try
        {
            if (this.localCard is null && this.contactlessReaderWithoutCan is string reader)
            {
                await this.PromptAccessNumberAsync(reader).ConfigureAwait(true);
                if (
                    this.localCard is LocalCardSnapshot primedCard
                    && this.isLoaded
                    && ReferenceEquals(this.Frame?.Content, this)
                )
                {
                    this.OpenCardPage(primedCard, initialTask: null);
                }

                return;
            }

            this.OpenCardPage(this.localCard, initialTask: null);
        }
        catch (Exception error)
        {
            this.ReportUnexpectedFailure("PIN codes click failed", error);
        }
    }

    private void OpenCardPage(LocalCardSnapshot? snapshot, PinCodeTask? initialTask)
    {
        CardPageNavigation payload = new()
        {
            Reader = snapshot?.Reader ?? this.selectedReader,
            Snapshot = snapshot,
            InitialTask = initialTask,
        };
        _ = this.Frame.Navigate(typeof(CardPage), payload);
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "An exception leaving an async void click handler terminates the process; errors are surfaced in the status bar."
    )]
    private async void IdentityAction_Click(object sender, RoutedEventArgs args)
    {
        try
        {
            if (this.localCard is LocalCardSnapshot card)
            {
                if (card.Travel is LocalTravelSource selected)
                {
                    await this.ShowTravelAsync(selected, holder: null).ConfigureAwait(true);
                }
                else
                {
                    this.OpenCardPage(card, PreferredTaskFor(card));
                }
                return;
            }

            if (this.contactlessReaderWithoutCan is string reader)
            {
                await this.PromptAccessNumberAsync(reader).ConfigureAwait(true);
                return;
            }

            if (this.remoteIdentity is { Scanner: ulong ticket } remote)
            {
                await this.ShowTravelAsync(
                        new PhoneTravelSource(remote.Handle, ticket),
                        remote.Card == DisplayedCard.Unavailable ? null : remote.DisplayName
                    )
                    .ConfigureAwait(true);
                return;
            }

            await this.RunRemoteCardAsync(quiet: false).ConfigureAwait(true);
        }
        catch (Exception error)
        {
            this.ReportUnexpectedFailure("identity action failed", error);
        }
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "An exception leaving an async void selection handler terminates the process; errors are surfaced in the status bar."
    )]
    private async void SelectReader_Click(object sender, RoutedEventArgs args)
    {
        if (
            !this.documentBusy
            && sender is RadioMenuFlyoutItem { Text: string reader }
            && this.inventory.Readers.Contains(reader, StringComparer.Ordinal)
            && !string.Equals(reader, this.selectedReader, StringComparison.Ordinal)
        )
        {
            this.selectedReader = reader;
            this.inspectionGeneration++;
            this.inspectedReaders = null;
            this.localCard = null;
            this.contactlessReaderWithoutCan = null;
            this.AbortActivePinPrompt();
            this.RefreshUi();
            if (this.checkingLocalCard)
            {
                this.pendingReinspection = true;
                return;
            }

            try
            {
                await this.CheckLocalCardAsync().ConfigureAwait(true);
            }
            catch (Exception error)
            {
                this.ReportUnexpectedFailure("reader selection inspect failed", error);
            }
        }
    }

    private async Task RunRemoteCardAsync(bool quiet)
    {
        if (
            this.readingGeneration == this.pairingGeneration
            || this.documentBusy
            || this.modalDialogOpen
            || !this.isLoaded
        )
        {
            return;
        }

        ulong generation = ++this.pairingGeneration;
        this.readingGeneration = generation;
        try
        {
            await this.OpenRemoteCardAsync(quiet, generation).ConfigureAwait(true);
        }
        finally
        {
            if (this.readingGeneration == generation)
            {
                this.readingGeneration = null;
            }
        }
    }

    private async Task OpenRemoteCardAsync(bool quiet, ulong generation)
    {
        ulong handle;
        try
        {
            handle = (await Task.Run(NativeRappService.OpenPairing).ConfigureAwait(true)).Handle;
        }
        catch (NativeRappException error) when (error.Code == "no_pairing")
        {
            if (generation != this.pairingGeneration)
            {
                return;
            }

            this.ClearRemotePairing();
            if (!quiet)
            {
                await this.PairAndReadAsync(generation).ConfigureAwait(true);
            }

            return;
        }
        catch (NativeRappException)
        {
            if (!quiet && generation == this.pairingGeneration)
            {
                this.ShowStatusError(Strings.Get("PhoneConnectionFailed"));
            }

            return;
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException)
        {
            if (!quiet)
            {
                this.ShowStatusError(Strings.Get("CardServiceNotInstalled"));
            }

            return;
        }

        if (generation != this.pairingGeneration)
        {
            NativeRappService.EndPairing(handle);
            return;
        }

        this.ReleaseRemoteIdentity();
        this.hasPairing = true;
        this.RefreshUi();
        await this.ReadPairedCardAsync(handle, quiet, generation).ConfigureAwait(true);
    }

    private async Task PairAndReadAsync(ulong generation)
    {
        if (
            this.modalDialogOpen
            || this.documentBusy
            || !this.isLoaded
            || this.XamlRoot is null
            || !ReferenceEquals(this.Frame.Content, this)
        )
        {
            return;
        }

        var dialog = new PairingDialog(this.dispatcher, PollInterval) { XamlRoot = this.XamlRoot };
        this.modalDialogOpen = true;
        try
        {
            _ = await dialog.ShowAsync();
        }
        finally
        {
            this.modalDialogOpen = false;
        }

        if (dialog.PairedHandle is ulong pairedHandle)
        {
            if (generation != this.pairingGeneration)
            {
                NativeRappService.EndPairing(pairedHandle);
                return;
            }

            this.ReleaseRemoteIdentity();
            this.hasPairing = true;
            this.RefreshUi();
            await this.ReadPairedCardAsync(pairedHandle, quiet: false, generation)
                .ConfigureAwait(true);
        }
    }

    private async Task ReadPairedCardAsync(ulong handle, bool quiet, ulong generation)
    {
        if (!quiet)
        {
            this.SetBusy(true);
        }

        try
        {
            CardReading reading = await Task.Run(() => NativeRappService.ReadCard(handle))
                .ConfigureAwait(true);

            if (generation != this.pairingGeneration)
            {
                return;
            }

            this.remoteIdentity = new RemoteIdentity(
                handle,
                reading.Identity?.DisplayName,
                reading.Target
            );
            this.StatusInfoBar.IsOpen = false;
            this.RefreshRemoteCard();
            this.RefreshUi();
        }
        catch (NativeRappException error)
        {
            if (generation != this.pairingGeneration)
            {
                return;
            }

            // A failed dial leaves the saved pairing available for a later attempt.
            if (error.Code == "revoked")
            {
                this.OnPairingRevoked();
            }
            else if (PhoneNotice.ForFailure(error.Code, quiet) is string message)
            {
                this.ShowStatusError(Strings.Get(message));
            }
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException)
        {
            if (!quiet && generation == this.pairingGeneration)
            {
                this.ShowStatusError(Strings.Get("CardServiceNotInstalled"));
            }
        }
        finally
        {
            if (generation == this.pairingGeneration)
            {
                this.SetBusy(false);
            }

            if (this.remoteIdentity?.Handle != handle)
            {
                NativeRappService.EndPairing(handle);
            }
        }
    }

    private async Task ShowTravelAsync(TravelSource source, string? holder)
    {
        if (this.travelWindow is not null)
        {
            this.travelWindow.Activate();
            return;
        }
        if (
            this.modalDialogOpen
            || this.documentBusy
            || this.readingGeneration is not null
            || App.MainWindow is not MainWindow window
        )
        {
            return;
        }
        this.modalDialogOpen = true;
        try
        {
            this.travelWindow = new TravelWindow(
                window,
                source,
                holder,
                PollInterval,
                this.ShowStatusError
            );
            await this.travelWindow.ShowAsync().ConfigureAwait(true);
        }
        catch (Exception error)
            when (error is InvalidOperationException or System.Runtime.InteropServices.COMException)
        {
            this.ShowStatusError(Strings.Get("TravelFailed"));
        }
        finally
        {
            this.travelWindow = null;
            this.modalDialogOpen = false;
            if (this.isLoaded && source is LocalTravelSource)
            {
                this.inspectedReaders = null;
                await this.CheckLocalCardAsync().ConfigureAwait(true);
            }
            else if (this.isLoaded)
            {
                this.RefreshRemoteCard();
            }
        }
    }

    private void ReleaseRemoteIdentity()
    {
        if (this.remoteIdentity is RemoteIdentity identity)
        {
            this.remoteIdentity = null;
            NativeRappService.EndPairing(identity.Handle);
        }
    }

    private void ClearRemotePairing()
    {
        this.ReleaseRemoteIdentity();
        this.hasPairing = false;
        this.RefreshUi();
    }

    private void OnPairingRevoked()
    {
        this.ClearRemotePairing();
        this.ShowInfoBar(InfoBarSeverity.Informational, Strings.Get("PairingRevoked"));
    }

    // Poll reads the watch snapshot under a native lock. It never contacts the phone.
    private void RefreshRemoteCard()
    {
        if (this.remoteIdentity is not RemoteIdentity identity)
        {
            return;
        }

        DisplayedCard card;
        ulong? scanner = null;
        try
        {
            var state = NativeRappService.PollPairing(identity.Handle);
            switch (state.State)
            {
                case PairingPhase.Revoked:
                    this.OnPairingRevoked();
                    return;
                case PairingPhase.Cancelled:
                    this.ClearRemotePairing();
                    return;
                default:
                    card = state.Card;
                    scanner = state.ScannerAction;
                    break;
            }
        }
        catch (Exception error) when (error is NativeRappException or JsonException)
        {
            card = DisplayedCard.Unavailable;
        }

        if (identity.Card != card || identity.Scanner != scanner)
        {
            this.remoteIdentity = identity with { Card = card, Scanner = scanner };
            this.RefreshUi();
        }
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "An exception leaving an async void click handler terminates the process; errors are surfaced in the status bar."
    )]
    private async void ForgetIdentity_Click(object sender, RoutedEventArgs args)
    {
        this.ForgetIdentityButton.IsEnabled = false;
        try
        {
            await this.ForgetIdentityAsync().ConfigureAwait(true);
        }
        catch (Exception error)
        {
            this.ReportUnexpectedFailure("forget pairing failed", error);
        }
        finally
        {
            this.ForgetIdentityButton.IsEnabled = true;
        }
    }

    private async Task ForgetIdentityAsync()
    {
        this.pairingGeneration++;
        this.SetBusy(true);
        try
        {
            await Task.Run(NativeRappService.ForgetPairings).ConfigureAwait(true);
            this.StatusInfoBar.IsOpen = false;
            this.ClearRemotePairing();
            if (this.isLoaded && ReferenceEquals(this.Frame?.Content, this))
            {
                if (
                    this.IdentityActionButton.Visibility == Visibility.Visible
                    && this.IdentityActionButton.IsEnabled
                )
                {
                    _ = this.IdentityActionButton.Focus(FocusState.Programmatic);
                }
                else if (this.RemoteAccessButton.Visibility == Visibility.Visible)
                {
                    _ = this.RemoteAccessButton.Focus(FocusState.Programmatic);
                }
            }
        }
        catch (NativeRappException)
        {
            this.ShowStatusError(Strings.Get("ForgetPairingFailed"));
            return;
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException)
        {
            this.ShowStatusError(Strings.Get("CardServiceNotInstalled"));
            return;
        }
        finally
        {
            this.SetBusy(false);
        }

        await this.CheckLocalCardAsync().ConfigureAwait(true);
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "Driver lane hint is informational and runs in an async void helper."
    )]
    private async void ShowDriverLaneHintIfNeeded()
    {
        try
        {
            if (this.driverDownload is null)
            {
                return;
            }

            LocalCardSupport support = await Task.Run(LocalCardService.DetectLocalCardSupport)
                .ConfigureAwait(true);

            if (this.isLoaded && support.State == "driver_not_installed")
            {
                this.DriverInfoBar.Message = Strings.Get("DriverLaneHint");
                this.DriverInfoBar.IsOpen = true;
            }
        }
        catch (Exception)
        {
            // Missing or unavailable card service is already surfaced by the card check path.
        }
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "Download and save errors must stay inside the async click handler."
    )]
    private async void GetDriversButton_Click(object sender, RoutedEventArgs args)
    {
        if (
            this.driverDownload is not { } download
            || sender is not Button button
            || this.documentBusy
            || this.modalDialogOpen
        )
        {
            return;
        }

        button.IsEnabled = false;
        this.DriverInfoBar.Severity = InfoBarSeverity.Informational;
        this.DriverInfoBar.Message = Strings.Get("DownloadingDriver");
        try
        {
            byte[] installer = await download.FetchAsync().ConfigureAwait(true);
            this.DriverInfoBar.Message = Strings.Get("DriverLaneHint");
            if (!this.isLoaded || !this.DriverInfoBar.IsOpen)
            {
                return;
            }

            if (this.documentBusy || this.modalDialogOpen || App.MainWindow is not Window window)
            {
                this.DriverInfoBar.Message = Strings.Get("DriverDownloadFailed");
                return;
            }

            // Ask for a path only. The existing file stays intact until SaveAsync succeeds.
            AppPickers.FileSavePicker picker = new(window.AppWindow.Id)
            {
                SuggestedStartLocation = AppPickers.PickerLocationId.Downloads,
                SuggestedFileName = download.SuggestedFileName,
                DefaultFileExtension = ".msi",
                ShowOverwritePrompt = true,
            };
            picker.FileTypeChoices.Add("Windows Installer", new List<string> { ".msi" });
            AppPickers.PickFileResult? file;
            this.modalDialogOpen = true;
            try
            {
                file = await picker.PickSaveFileAsync();
            }
            finally
            {
                this.modalDialogOpen = false;
            }

            if (file is not null)
            {
                await download.SaveAsync(file.Path, installer).ConfigureAwait(true);
                this.DriverInfoBar.IsOpen = false;
            }
        }
        catch (Exception error)
        {
#if DEBUG
            DevErrorLog.Report("driver download failed", error.GetType().Name);
#else
            _ = error;
#endif
            this.DriverInfoBar.Severity = InfoBarSeverity.Error;
            this.DriverInfoBar.Message = Strings.Get("DriverDownloadFailed");
        }
        finally
        {
            button.IsEnabled = true;
        }
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "An exception leaving an async void timer handler terminates the process; card polling tolerates transient failures."
    )]
    private async void CheckLocalCard()
    {
        try
        {
            await this.CheckLocalCardAsync().ConfigureAwait(true);
        }
        catch (Exception)
        {
            // Next timer tick retries.
        }
    }

    private async Task CheckLocalCardAsync()
    {
        if (this.checkingLocalCard || this.documentBusy || this.travelWindow is not null)
        {
            return;
        }

        this.RefreshRemoteCard();
        this.checkingLocalCard = true;
        try
        {
            do
            {
                this.pendingReinspection = false;
                await this.InspectLocalCardOnChangeAsync().ConfigureAwait(true);
            } while (this.pendingReinspection && !this.documentBusy && this.isLoaded);
        }
        finally
        {
            this.checkingLocalCard = false;
        }
    }

    private async Task InspectLocalCardOnChangeAsync()
    {
        ulong generation = this.inspectionGeneration;
        ReaderList inventory;
        try
        {
            inventory = await Task.Run(LocalCardService.Inventory).ConfigureAwait(true);
        }
        catch (NativeRappException)
        {
            if (generation != this.inspectionGeneration || !this.isLoaded)
            {
                return;
            }

            this.ClearLocalCardState();
            return;
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException)
        {
            if (generation != this.inspectionGeneration || !this.isLoaded)
            {
                return;
            }

            this.ClearLocalCardState();
            this.retryAt = DateTimeOffset.UtcNow + RetryInterval;
            this.ShowStatusError(Strings.Get("CardServiceNotInstalled"));
            return;
        }

        if (generation != this.inspectionGeneration || !this.isLoaded)
        {
            return;
        }

        var readers = inventory.Readers;
        bool unchanged = inventory.SameSlots(this.inventory);
        this.inventory = inventory;
        if (
            unchanged
            && this.inspectedReaders is not null
            && readers.SequenceEqual(this.inspectedReaders, StringComparer.Ordinal)
            && (this.retryAt is null || DateTimeOffset.UtcNow < this.retryAt)
        )
        {
            return;
        }

        this.retryAt = null;
        if (readers.Count == 0)
        {
            this.autoOpenedCardKey = null;
            this.pin2ChangeRequiredCardKey = null;
            this.ClearPin2FailureIfPresent();
            this.AbortActivePinPrompt();
        }

        this.inspectedReaders = null;
        string? targetReader = null;
        try
        {
            if (this.selectedReader is not null)
            {
                targetReader = readers.FirstOrDefault(r =>
                    string.Equals(r, this.selectedReader, StringComparison.Ordinal)
                );
                if (targetReader is null)
                {
                    this.selectedReader = null;
                }
            }

            if (targetReader is null && readers.Count > 0)
            {
                targetReader =
                    readers.FirstOrDefault(reader =>
                        !reader.Contains("Virtual", StringComparison.OrdinalIgnoreCase)
                    ) ?? readers[0];
            }

            this.UpdateReaderSelector(readers, targetReader);
            this.cardUnresponsive =
                targetReader is not null
                && inventory.Observations.GetValueOrDefault(targetReader)?.Mute == true;

            if (targetReader is not null)
            {
                LocalCardSnapshot snapshot = await Task.Run(() =>
                        LocalCardService.Inspect(targetReader)
                    )
                    .ConfigureAwait(true);
                if (generation != this.inspectionGeneration || !this.isLoaded)
                {
                    return;
                }

                bool cardChanged = !string.Equals(
                    this.localCard?.IdentityKey,
                    snapshot.IdentityKey,
                    StringComparison.Ordinal
                );
                if (cardChanged)
                {
                    this.AbortActivePinPrompt();
                }

                this.selectedReader = targetReader;
                this.contactlessReaderWithoutCan = null;
                this.localCard = snapshot;
                this.inspectedReaders = readers;
                if (
                    snapshot.Pin2Changed == true
                    || !string.Equals(
                        snapshot.IdentityKey,
                        this.pin2ChangeRequiredCardKey,
                        StringComparison.Ordinal
                    )
                )
                {
                    this.pin2ChangeRequiredCardKey = null;
                    this.ClearPin2FailureIfPresent();
                }

                this.RefreshUi();
                this.AutoOpenPinCodesIfNeeded(snapshot);
                return;
            }

            this.localCard = null;
            this.contactlessReaderWithoutCan = null;
            this.inspectedReaders = readers;
            this.RefreshUi();
        }
        catch (NativeRappException error)
            when (error.Code == "access_number_required" && targetReader is not null)
        {
            if (generation != this.inspectionGeneration || !this.isLoaded)
            {
                return;
            }

            this.autoOpenedCardKey = null;
            this.localCard = null;
            this.contactlessReaderWithoutCan = targetReader;
            this.inspectedReaders = readers;
            this.AbortActivePinPrompt();
            this.RefreshUi();
        }
        catch (NativeRappException)
        {
            this.HandleInspectionTransientFailure(readers, generation);
        }
        catch (JsonException)
        {
            this.HandleInspectionTransientFailure(readers, generation);
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException)
        {
            if (generation != this.inspectionGeneration || !this.isLoaded)
            {
                return;
            }

            this.ClearLocalCardState();
            this.retryAt = DateTimeOffset.UtcNow + RetryInterval;
            this.ShowStatusError(Strings.Get("CardServiceNotInstalled"));
        }
    }

    private void ClearLocalCardState()
    {
        this.cardUnresponsive = false;
        this.inventory = new();
        this.selectedReader = null;
        this.inspectedReaders = null;
        this.autoOpenedCardKey = null;
        this.pin2ChangeRequiredCardKey = null;
        this.localCard = null;
        this.contactlessReaderWithoutCan = null;
        this.ClearPin2FailureIfPresent();
        this.AbortActivePinPrompt();
        this.UpdateReaderSelector([]);
        this.RefreshUi();
    }

    private void HandleInspectionTransientFailure(IReadOnlyList<string> readers, ulong generation)
    {
        if (generation != this.inspectionGeneration || !this.isLoaded)
        {
            return;
        }

        this.autoOpenedCardKey = null;
        this.localCard = null;
        this.contactlessReaderWithoutCan = null;
        this.inspectedReaders = readers;
        // A busy reader can become available without another insertion.
        this.retryAt = DateTimeOffset.UtcNow + RetryInterval;
        this.AbortActivePinPrompt();
        this.RefreshUi();
    }

    private void ClearPin2FailureIfPresent()
    {
        if (
            string.Equals(
                this.pendingFailure,
                Strings.Get("Pin2ChangeRequiredText"),
                StringComparison.Ordinal
            )
        )
        {
            this.pendingFailure = null;
        }
    }

    private void AbortActivePinPrompt()
    {
        if (this.activePinPromptBox is PasswordBox box)
        {
            box.Password = string.Empty;
        }

        this.activePinPromptDialog?.Hide();
    }

    private void UpdateReaderSelector(IReadOnlyList<string> readers, string? activeReader = null)
    {
        if (this.ReaderChoices.IsOpen)
        {
            this.ReaderChoices.Hide();
        }
        this.ReaderChoices.Items.Clear();
        this.ReaderSelectorBox.Visibility =
            readers.Count > 1 ? Visibility.Visible : Visibility.Collapsed;
        if (readers.Count <= 1)
        {
            return;
        }

        ToolTipService.SetToolTip(
            this.ReaderSelectorBox,
            AutomationProperties.GetName(this.ReaderSelectorBox)
        );
        foreach (var reader in readers)
        {
            var choice = new RadioMenuFlyoutItem
            {
                Text = reader,
                IsChecked = string.Equals(reader, activeReader, StringComparison.Ordinal),
            };
            choice.Click += this.SelectReader_Click;
            this.ReaderChoices.Items.Add(choice);
        }
    }

    private void AutoOpenPinCodesIfNeeded(LocalCardSnapshot snapshot)
    {
        if (!snapshot.OpensPinCodesAutomatically)
        {
            return;
        }

        string? key = snapshot.IdentityKey;
        if (key is null)
        {
            return;
        }

        bool firstSight = !string.Equals(key, this.autoOpenedCardKey, StringComparison.Ordinal);
        if (
            firstSight
            && !this.modalDialogOpen
            && !this.documentBusy
            && this.isLoaded
            && ReferenceEquals(this.Frame.Content, this)
        )
        {
            this.autoOpenedCardKey = key;
            this.OpenCardPage(snapshot, PreferredTaskFor(snapshot));
        }
    }

    private static PinCodeTask? PreferredTaskFor(LocalCardSnapshot snapshot)
    {
        if (snapshot.LooksUnactivated)
        {
            return null;
        }

        if (snapshot.PukUnavailable)
        {
            if (snapshot.Pin2RequiresChangeBeforeSigning && snapshot.CanChangePin2)
            {
                return PinCodeTask.ChangePin2;
            }

            return snapshot.CanChangePin1 ? PinCodeTask.ChangePin1 : null;
        }

        if (snapshot.Pin1BelowFloor)
        {
            return PinCodeTask.ResetPin1;
        }

        if (snapshot.Pin2BelowFloor)
        {
            return PinCodeTask.ResetPin2;
        }

        return snapshot.Pin2RequiresChangeBeforeSigning
            ? PinCodeTask.ChangePin2
            : PinCodeTask.ChangePin1;
    }

    internal LocalCardSnapshot? EnrolledCard =>
        !this.modalDialogOpen
        && !this.documentBusy
        && this.localCard is { SavedCan: true, TravelEvents: not null }
            ? this.localCard
            : null;

    internal async Task ForgetCanAsync(LocalCardSnapshot selected)
    {
        if (!ReferenceEquals(this.EnrolledCard, selected))
        {
            return;
        }
        try
        {
            if (await Task.Run(() => LocalCardService.ForgetCan(selected)).ConfigureAwait(true))
            {
                this.inspectedReaders = null;
                if (this.isLoaded)
                {
                    await this.InspectLocalCardOnChangeAsync().ConfigureAwait(true);
                }
            }
        }
        catch (NativeRappException)
        {
            this.ShowStatusError(Strings.Get("UnexpectedOperationError"));
        }
    }

    private async Task PromptAccessNumberAsync(string reader)
    {
        if (
            this.modalDialogOpen
            || this.documentBusy
            || !this.isLoaded
            || this.XamlRoot is null
            || !ReferenceEquals(this.Frame.Content, this)
        )
        {
            return;
        }

        bool primed;
        this.modalDialogOpen = true;
        try
        {
            primed = await AccessNumberWindow
                .ShowAsync(reader, this.inventory.Observations.GetValueOrDefault(reader))
                .ConfigureAwait(true);
        }
        finally
        {
            this.modalDialogOpen = false;
        }

        if (primed && this.isLoaded)
        {
            this.inspectedReaders = null;
            await this.InspectLocalCardOnChangeAsync().ConfigureAwait(true);
        }
    }

    // ---- Document drag/drop, pile management, verification, and signing ----

    private void DocumentDropBox_DragOver(object sender, DragEventArgs args)
    {
        if (!this.documentBusy && args.DataView.Contains(StandardDataFormats.StorageItems))
        {
            args.AcceptedOperation = DataPackageOperation.Copy;
            this.DocumentDropBox.BorderBrush = LookupBrush("AccentFillColorDefaultBrush");
            this.DocumentDropBox.BorderThickness = new Thickness(DropHighlightThickness);
        }
    }

    private void DocumentDropBox_DragLeave(object sender, DragEventArgs args)
    {
        this.ResetDropOutline();
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "An exception leaving an async void Drop handler terminates the process; provider errors are surfaced cleanly."
    )]
    private async void DocumentDropBox_Drop(object sender, DragEventArgs args)
    {
        this.ResetDropOutline();
        if (this.documentBusy || !args.DataView.Contains(StandardDataFormats.StorageItems))
        {
            return;
        }

        DragOperationDeferral deferral = args.GetDeferral();
        try
        {
            IReadOnlyList<IStorageItem> items = await args.DataView.GetStorageItemsAsync();
            if (this.documentBusy || !this.isLoaded)
            {
                return;
            }

            List<string> paths = [];
            foreach (IStorageItem item in items)
            {
                if (item is StorageFile file && !string.IsNullOrEmpty(file.Path))
                {
                    paths.Add(file.Path);
                }
            }

            if (paths.Count == 0 && items.Count > 0)
            {
                this.ShowInfoBar(InfoBarSeverity.Informational, Strings.Get("NoFilesDropped"));
                return;
            }

            this.AddDocuments(paths);
        }
        catch (Exception error)
        {
            this.ReportUnexpectedFailure("drop documents failed", error);
        }
        finally
        {
            deferral.Complete();
        }
    }

    private void ResetDropOutline()
    {
        this.DocumentDropBox.BorderBrush = LookupBrush("ControlStrokeColorDefaultBrush");
        this.DocumentDropBox.BorderThickness = new Thickness(1);
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "An exception leaving an async void click handler terminates the process; errors are surfaced cleanly."
    )]
    private async void ChooseDocuments_Click(object sender, RoutedEventArgs args)
    {
        if (this.documentBusy || this.modalDialogOpen || App.MainWindow is not Window window)
        {
            return;
        }

        FileOpenPicker picker = new()
        {
            SuggestedStartLocation = PickerLocationId.DocumentsLibrary,
        };
        picker.FileTypeFilter.Add("*");

        IReadOnlyList<StorageFile> files;
        this.modalDialogOpen = true;
        try
        {
            InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(window));
            files = await picker.PickMultipleFilesAsync();
        }
        catch (Exception error)
        {
#if DEBUG
            DevErrorLog.Report("file chooser not opened", error.GetType().Name);
#else
            _ = error;
#endif
            this.ShowStatusError(Strings.Get("FileChooserNotOpened"));
            return;
        }
        finally
        {
            this.modalDialogOpen = false;
        }

        if (!this.documentBusy && this.isLoaded && files is { Count: > 0 })
        {
            this.AddDocuments(files.Select(file => file.Path).Where(path => path.Length > 0));
        }
    }

    private void ClearDocuments_Click(object sender, RoutedEventArgs args)
    {
        if (this.documentBusy || this.queuedDocuments.Count == 0)
        {
            return;
        }

        this.queuedDocuments.Clear();
        this.selectedFormat = DocumentFormat.Pades;
        this.batchRevision++;
        this.RebuildDocumentPile();
        this.RefreshUi();
    }

    private void FormatRadio_Checked(object sender, RoutedEventArgs args)
    {
        if (
            this.updatingFormat
            || this.documentBusy
            || this.FormatPdfRadio is null
            || this.FormatAsicERadio is null
        )
        {
            return;
        }

        DocumentFormat next = ReferenceEquals(sender, this.FormatAsicERadio)
            ? DocumentFormat.AsicE
            : DocumentFormat.Pades;
        if (this.AllQueuedArePdfs() && this.selectedFormat != next)
        {
            this.selectedFormat = next;
            this.batchRevision++;
        }
    }

    private void AddDocuments(IEnumerable<string> paths)
    {
        bool hadFiles = this.queuedDocuments.Count > 0;
        bool wasAllPdfs = this.AllQueuedArePdfs();
        bool changed = false;
        foreach (string path in paths)
        {
            if (!this.queuedDocuments.Contains(path, StringComparer.OrdinalIgnoreCase))
            {
                this.queuedDocuments.Add(path);
                changed = true;
            }
        }

        if (!changed)
        {
            return;
        }

        bool nowAllPdfs = this.AllQueuedArePdfs();
        if (!nowAllPdfs)
        {
            this.selectedFormat = DocumentFormat.AsicE;
        }
        else if (!hadFiles || !wasAllPdfs)
        {
            this.selectedFormat = DocumentFormat.Pades;
        }

        this.batchRevision++;
        this.RebuildDocumentPile();
        this.RefreshUi();
    }

    private void RemoveDocument(string path)
    {
        if (this.documentBusy)
        {
            return;
        }

        bool wasAllPdfs = this.AllQueuedArePdfs();
        int removed = this.queuedDocuments.RemoveAll(item =>
            string.Equals(item, path, StringComparison.OrdinalIgnoreCase)
        );
        if (removed == 0)
        {
            return;
        }

        bool nowAllPdfs = this.AllQueuedArePdfs();
        if (this.queuedDocuments.Count == 0)
        {
            this.selectedFormat = DocumentFormat.Pades;
        }
        else if (!nowAllPdfs)
        {
            this.selectedFormat = DocumentFormat.AsicE;
        }
        else if (!wasAllPdfs)
        {
            this.selectedFormat = DocumentFormat.Pades;
        }

        this.batchRevision++;
        this.RebuildDocumentPile();
        this.RefreshUi();
    }

    private bool AllQueuedArePdfs() =>
        this.queuedDocuments.Count > 0 && this.queuedDocuments.All(IsPdfPath);

    private static bool IsPdfPath(string path) =>
        string.Equals(Path.GetExtension(path), ".pdf", StringComparison.OrdinalIgnoreCase);

    private void RebuildDocumentPile() =>
        this.DocumentPileList.ItemsSource = this
            .queuedDocuments.Select(static path => new QueuedDocument(path))
            .ToArray();

    private void RemoveDocument_Click(object sender, RoutedEventArgs args)
    {
        if (sender is Button { DataContext: QueuedDocument row })
        {
            this.RemoveDocument(row.FilePath);
        }
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "An exception leaving an async void click handler terminates the process; errors are surfaced in the status bar."
    )]
    private async void VerifyDocuments_Click(object sender, RoutedEventArgs args)
    {
        if (this.documentBusy || this.modalDialogOpen || this.queuedDocuments.Count == 0)
        {
            return;
        }

        string[] targets = [.. this.queuedDocuments];
        this.documentBusy = true;
        this.pendingFailure = null;
        this.pendingOutcome = null;
        this.CancelOutcomeAutoClear();
        this.ShowStatusProgress(Strings.Get("VerifyingDocuments"));
        this.RefreshUi();

        try
        {
            var results = new List<VerifiedFile>(targets.Length);
            foreach (string path in targets)
            {
                VerifiedFile result = await Task.Run(() => LocalCardService.VerifyContainer(path))
                    .ConfigureAwait(true);
                if (!this.isLoaded || !ReferenceEquals(this.Frame.Content, this))
                {
                    return;
                }
                results.Add(result);
            }

            _ = this.Frame.Navigate(typeof(VerificationPage), results.ToArray());
        }
        catch (Exception error) when (error is JsonException or NativeRappException)
        {
            this.ShowStatusError(Strings.Get("VerificationUnavailable"));
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException)
        {
            this.ShowStatusError(Strings.Get("CardServiceNotInstalled"));
        }
        catch (Exception error)
        {
            this.ReportUnexpectedFailure("verify documents failed", error);
        }
        finally
        {
            this.documentBusy = false;
            this.RefreshUi();
        }
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "An exception leaving an async void click handler terminates the process; errors are surfaced in the status bar."
    )]
    private async void SignDocuments_Click(object sender, RoutedEventArgs args)
    {
        this.RefreshRemoteCard();
        if (
            this.documentBusy
            || this.modalDialogOpen
            || this.queuedDocuments.Count == 0
            || !this.CanSignNow()
        )
        {
            return;
        }

        LocalCardSnapshot? signingCard = this.localCard;
        bool useLocalCard = signingCard is not null;
        string? boundReader = signingCard?.Reader;
        string? boundSerial = signingCard?.Serial;
        PhoneSelection? phone = useLocalCard ? null : this.remoteIdentity?.Target;
        if (!useLocalCard && phone is null)
        {
            return;
        }
        ulong capturedRevision = this.batchRevision;
        DocumentFormat format = this.AllQueuedArePdfs()
            ? this.selectedFormat
            : DocumentFormat.AsicE;
        string[] targets = [.. this.queuedDocuments];

        if (
            useLocalCard && (string.IsNullOrEmpty(boundReader) || string.IsNullOrEmpty(boundSerial))
        )
        {
            this.ShowStatusError(Strings.Get("CardChangedDuringPrompt"));
            this.RefreshUi();
            return;
        }

        this.documentBusy = true;
        this.pendingFailure = null;
        this.pendingOutcome = null;
        this.CancelOutcomeAutoClear();
        this.RefreshUi();

        List<string> signedPaths = [];
        List<string> signedOutputs = [];
        List<string> failures = [];
        bool anyDevelopmentBuild = false;
        bool needPin2Change = false;
        bool reinspectAfter = false;
        byte[]? enteredPinBytes = null;

        try
        {
            if (useLocalCard)
            {
                // Fresh pre-prompt inspect catches same-reader card swaps before
                // asking for Signature PIN 2.
                LocalCardSnapshot fresh = await Task.Run(() =>
                        LocalCardService.Inspect(boundReader!)
                    )
                    .ConfigureAwait(true);
                if (
                    !string.Equals(fresh.Serial, boundSerial, StringComparison.Ordinal)
                    || !fresh.CanSign
                )
                {
                    this.localCard = fresh;
                    if (fresh.Pin2RequiresChangeBeforeSigning)
                    {
                        this.pin2ChangeRequiredCardKey = fresh.IdentityKey;
                        this.pendingFailure = Strings.Get("Pin2ChangeRequiredText");
                    }
                    else
                    {
                        this.pendingFailure = Strings.Get("CardChangedDuringPrompt");
                    }

                    return;
                }

                signingCard = fresh;
                this.localCard = fresh;

                enteredPinBytes = await this.PromptForPin2Async(signingCard, targets, format)
                    .ConfigureAwait(true);
                if (enteredPinBytes is null)
                {
                    return;
                }

                if (
                    this.localCard is null
                    || !string.Equals(this.localCard.Reader, boundReader, StringComparison.Ordinal)
                    || !string.Equals(this.localCard.Serial, boundSerial, StringComparison.Ordinal)
                )
                {
                    this.pendingFailure = Strings.Get("CardChangedDuringPrompt");
                    return;
                }

                if (this.batchRevision != capturedRevision)
                {
                    this.pendingFailure = Strings.Get("BatchChangedDuringPrompt");
                    return;
                }
            }

            this.ShowStatusProgress(Strings.Get("SigningDocumentProgress"));
            this.RefreshUi();

            if (format == DocumentFormat.AsicE)
            {
                DocumentSignReport report = await Task.Run(() =>
                        LocalCardService.SignDocuments(
                            new SigningBatch(targets, phone, Stage: null),
                            enteredPinBytes,
                            string.Empty,
                            boundReader,
                            boundSerial
                        )
                    )
                    .ConfigureAwait(true);
                if (report.Verified)
                {
                    signedPaths.AddRange(targets);
                    signedOutputs.Add(report.OutputPath);
                    anyDevelopmentBuild |= !string.IsNullOrEmpty(report.DevelopmentBuild);
                }
                else
                {
                    failures.Add(Strings.Format("SignatureDidNotVerify", report.OutputPath));
                }
            }
            else
            {
                List<PendingPdf> pending = [];
                try
                {
                    foreach (string pdf in targets)
                    {
                        try
                        {
                            PendingPdf? completed = await Task.Run(() =>
                                    LocalCardService.SignPdf(
                                        pdf,
                                        enteredPinBytes,
                                        boundReader,
                                        boundSerial,
                                        phone
                                    )
                                )
                                .ConfigureAwait(true);
                            if (completed is not null)
                            {
                                pending.Add(completed);
                            }
                            else
                            {
                                failures.Add(
                                    Strings.Format("SignatureDidNotVerify", Path.GetFileName(pdf))
                                );
                            }
                        }
                        catch (NativeRappException error)
                        {
                            if (
                                string.Equals(
                                    error.Code,
                                    "pin2_change_required",
                                    StringComparison.Ordinal
                                )
                            )
                            {
                                needPin2Change = true;
                            }

                            failures.Add($"{Path.GetFileName(pdf)}: {error.Message}");
                            break;
                        }
                        catch (Exception error)
                        {
                            // Stop signing, but still offer every completed PDF.
#if DEBUG
                            DevErrorLog.Report("PDF staging failed", error.GetType().Name);
#else
                            _ = error;
#endif
                            failures.Add(
                                $"{Path.GetFileName(pdf)}: {Strings.Get("UnexpectedOperationError")}"
                            );
                            break;
                        }
                    }

                    // No card session or PIN is needed while choosing a destination.
                    if (enteredPinBytes is not null)
                    {
                        CryptographicOperations.ZeroMemory(enteredPinBytes);
                        enteredPinBytes = null;
                    }
                    foreach (PendingPdf completed in pending)
                    {
                        try
                        {
                            string? saved = await completed
                                .SaveAsAsync(this.ChoosePdfAsync, this.ExplainPdfSaveAsync)
                                .ConfigureAwait(true);
                            if (saved is not null)
                            {
                                signedPaths.Add(completed.Source);
                                signedOutputs.Add(saved);
                                anyDevelopmentBuild |= completed.Development;
                            }
                        }
                        catch (Exception error)
                        {
#if DEBUG
                            DevErrorLog.Report("PDF picker failed", error.GetType().Name);
#else
                            _ = error;
#endif
                            failures.Add(
                                $"{Path.GetFileName(completed.Source)}: {Strings.Get("UnexpectedOperationError")}"
                            );
                        }
                    }
                }
                finally
                {
                    foreach (var item in pending)
                    {
                        item.Dispose();
                    }
                }
            }
        }
        catch (NativeRappException error)
        {
            if (string.Equals(error.Code, "pin2_change_required", StringComparison.Ordinal))
            {
                needPin2Change = true;
            }

            failures.Add(error.Message);
        }
        catch (JsonException)
        {
            failures.Add(Strings.Get("CardServiceResponseUnreadable"));
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException)
        {
            failures.Add(Strings.Get("CardServiceNotInstalled"));
        }
        catch (Exception error)
        {
#if DEBUG
            DevErrorLog.Report("document signing failed", error.GetType().Name);
#else
            _ = error;
#endif
            failures.Add(Strings.Get("UnexpectedOperationError"));
        }
        finally
        {
            if (enteredPinBytes is not null)
            {
                CryptographicOperations.ZeroMemory(enteredPinBytes);
            }

            this.documentBusy = false;

            if (signedPaths.Count > 0)
            {
                bool wasAllPdfs = this.AllQueuedArePdfs();
                int removed = this.queuedDocuments.RemoveAll(item =>
                    signedPaths.Contains(item, StringComparer.OrdinalIgnoreCase)
                );
                if (removed > 0)
                {
                    if (this.queuedDocuments.Count == 0)
                    {
                        this.selectedFormat = DocumentFormat.Pades;
                    }
                    else if (!this.AllQueuedArePdfs())
                    {
                        this.selectedFormat = DocumentFormat.AsicE;
                    }
                    else if (!wasAllPdfs)
                    {
                        this.selectedFormat = DocumentFormat.Pades;
                    }

                    this.batchRevision++;
                    this.RebuildDocumentPile();
                }

                if (signedOutputs.Count == 1)
                {
                    string outputName = Path.GetFileName(signedOutputs[0]);
                    this.pendingOutcome = anyDevelopmentBuild
                        ? Strings.Format("DocumentSignedDevelopment", outputName)
                        : Strings.Format("DocumentSignedNamed", outputName);
                }
                else
                {
                    this.pendingOutcome = anyDevelopmentBuild
                        ? Strings.Format("DocumentsSignedCountDevelopment", signedOutputs.Count)
                        : Strings.Format("DocumentsSignedCount", signedOutputs.Count);
                }
            }

            if (failures.Count > 0)
            {
                if (needPin2Change)
                {
                    this.pin2ChangeRequiredCardKey = signingCard?.IdentityKey;
                    this.pendingFailure = Strings.Get("Pin2ChangeRequiredText");
                }
                else
                {
                    this.pendingFailure = string.Join("\n", failures);
                }

                reinspectAfter = useLocalCard;
            }

            this.RefreshUi();
            if (this.pendingFailure is null && this.pendingOutcome is not null)
            {
                this.ScheduleOutcomeAutoClear();
            }
        }

        if (reinspectAfter && this.isLoaded)
        {
            this.inspectedReaders = null;
            try
            {
                await this.CheckLocalCardAsync().ConfigureAwait(true);
            }
            catch (Exception error)
            {
#if DEBUG
                DevErrorLog.Report("post-sign card reinspect failed", error.GetType().Name);
#else
                _ = error;
#endif
            }
        }
    }

    private async Task<string?> ChoosePdfAsync(string suggested)
    {
        if (!this.isLoaded || App.MainWindow is not Window window)
        {
            return null;
        }

        AppPickers.FileSavePicker picker = new(window.AppWindow.Id)
        {
            SuggestedStartFolder = Path.GetDirectoryName(suggested)!,
            SuggestedFileName = Path.GetFileName(suggested),
            DefaultFileExtension = ".pdf",
            // The writer only creates new files. Never ask to confirm an impossible overwrite.
            ShowOverwritePrompt = false,
        };
        picker.FileTypeChoices.Add("PDF", new List<string> { ".pdf" });
        AppPickers.PickFileResult? file = await picker.PickSaveFileAsync();
        return file?.Path;
    }

    private async Task ExplainPdfSaveAsync(bool exists)
    {
        if (!this.isLoaded)
        {
            return;
        }
        ContentDialog dialog = new()
        {
            XamlRoot = this.XamlRoot,
            Content = Strings.Get(exists ? "FileAlreadyExists" : "SignedPdfSaveFailed"),
            CloseButtonText = Strings.Get("OkAction"),
        };
        _ = await dialog.ShowAsync();
    }

    /// <summary>
    /// Modal Signature PIN 2 prompt matching macOS `StatusView+PinPrompt.swift`,
    /// displaying the bound card identity and document batch summary, enforcing
    /// the inspected card's PIN 2 digit limits, and returning an owned UTF-8 byte
    /// buffer that the caller zeroes in a <c>finally</c> block.
    /// </summary>
    private async Task<byte[]?> PromptForPin2Async(
        LocalCardSnapshot card,
        string[] targets,
        DocumentFormat format
    )
    {
        if (
            this.modalDialogOpen
            || !this.isLoaded
            || this.XamlRoot is null
            || !ReferenceEquals(this.Frame.Content, this)
        )
        {
            return null;
        }

        int minLength =
            card.Pin2Lengths?.Min
            ?? (card.EstonianCard ? DefaultEstonianPin2MinLength : DefaultFineidPin2MinLength);
        int maxLength = card.Pin2Lengths?.Max ?? DefaultPin2MaxLength;

        string signerName = !string.IsNullOrWhiteSpace(card.Person) ? card.Person : card.Reader;
        string formatLabel =
            format == DocumentFormat.AsicE
                ? Strings.Get("FormatAsicERadio/Content")
                : Strings.Get("FormatPdfRadio/Content");
        string summary =
            targets.Length == 1
                ? Strings.Format(
                    "PinPromptSummarySingle",
                    signerName,
                    Path.GetFileName(targets[0]),
                    formatLabel
                )
                : Strings.Format("PinPromptSummaryBatch", signerName, targets.Length, formatLabel);

        TextBlock summaryText = new()
        {
            Text = summary,
            Foreground = LookupBrush("TextFillColorSecondaryBrush"),
            TextWrapping = TextWrapping.WrapWholeWords,
        };
        PasswordBox pinBox = new()
        {
            MaxLength = maxLength,
            PasswordRevealMode = PasswordRevealMode.Hidden,
            Width = PinFieldWidth,
            HorizontalAlignment = HorizontalAlignment.Left,
        };
        string pinLabel = Strings.Get("Pin2Label");
        AutomationProperties.SetName(pinBox, pinLabel);

        StackPanel content = new() { Spacing = PinDialogSpacing };
        content.Children.Add(summaryText);
        content.Children.Add(pinBox);

        ContentDialog dialog = new()
        {
            Title = pinLabel,
            Content = content,
            PrimaryButtonText = Strings.Get("SignActionPlain"),
            CloseButtonText = Strings.Get("CancelAction"),
            DefaultButton = ContentDialogButton.Primary,
            IsPrimaryButtonEnabled = false,
            XamlRoot = this.XamlRoot,
        };

        pinBox.PasswordChanged += (s, e) =>
        {
            string current = pinBox.Password;
            bool needsFilter = current.Length > maxLength;
            if (!needsFilter)
            {
                for (int i = 0; i < current.Length; i++)
                {
                    if (!char.IsAsciiDigit(current[i]))
                    {
                        needsFilter = true;
                        break;
                    }
                }
            }

            if (needsFilter)
            {
                char[] filtered = new char[Math.Min(current.Length, maxLength)];
                try
                {
                    int count = 0;
                    for (int i = 0; i < current.Length && count < maxLength; i++)
                    {
                        if (char.IsAsciiDigit(current[i]))
                        {
                            filtered[count++] = current[i];
                        }
                    }

                    pinBox.Password = new string(filtered, 0, count);
                }
                finally
                {
                    Array.Clear(filtered);
                }

                return;
            }

            dialog.IsPrimaryButtonEnabled =
                current.Length >= minLength && current.Length <= maxLength;
        };

        dialog.Opened += (s, e) => _ = pinBox.Focus(FocusState.Programmatic);

        this.modalDialogOpen = true;
        this.activePinPromptDialog = dialog;
        this.activePinPromptBox = pinBox;
        try
        {
            ContentDialogResult result = await dialog.ShowAsync();
            if (result != ContentDialogResult.Primary)
            {
                return null;
            }

            string entered = pinBox.Password;
            return entered.Length >= minLength && entered.Length <= maxLength
                ? Encoding.UTF8.GetBytes(entered)
                : null;
        }
        finally
        {
            pinBox.Password = string.Empty;
            this.activePinPromptBox = null;
            this.activePinPromptDialog = null;
            this.modalDialogOpen = false;
        }
    }

    private void StatusOkButton_Click(object sender, RoutedEventArgs args)
    {
        this.CancelOutcomeAutoClear();
        if (this.pendingFailure is not null)
        {
            this.pendingFailure = null;
            if (this.pendingOutcome is not null)
            {
                this.ScheduleOutcomeAutoClear();
            }
        }
        else
        {
            this.pendingOutcome = null;
        }

        this.RefreshUi();
    }

    private void ShowStatusProgress(string text)
    {
        this.StatusSpinner.IsActive = true;
        this.StatusSpinner.Visibility = Visibility.Visible;
        this.StatusOutcomeIcon.Visibility = Visibility.Collapsed;
        this.StatusMessageText.Text = text;
        this.StatusMessageText.Foreground = LookupBrush("TextFillColorPrimaryBrush");
        this.StatusOkButton.Visibility = Visibility.Collapsed;
    }

    internal void ShowStatusError(string message)
    {
        this.CancelOutcomeAutoClear();
        this.pendingFailure = message;
        this.RefreshUi();
    }

    private void ReportUnexpectedFailure(string operation, Exception error)
    {
#if DEBUG
        DevErrorLog.Report(operation, error.GetType().Name);
#else
        _ = operation;
        _ = error;
#endif
        this.ShowStatusError(Strings.Get("UnexpectedOperationError"));
    }

    private void ScheduleOutcomeAutoClear()
    {
        this.CancelOutcomeAutoClear();
        CancellationTokenSource cts = new();
        this.outcomeClearCts = cts;
        _ = this.AutoClearOutcomeAsync(cts.Token);
    }

    private async Task AutoClearOutcomeAsync(CancellationToken token)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(OutcomeAutoClearSeconds), token)
                .ConfigureAwait(true);
            if (!token.IsCancellationRequested && this.pendingFailure is null)
            {
                this.pendingOutcome = null;
                this.RefreshUi();
            }
        }
        catch (TaskCanceledException)
        {
            // Superseded by a newer status or acknowledgement.
        }
    }

    private void CancelOutcomeAutoClear()
    {
        if (this.outcomeClearCts is CancellationTokenSource cts)
        {
            this.outcomeClearCts = null;
            cts.Cancel();
            cts.Dispose();
        }
    }

    private bool IsLocallyBlockedByInitialPin2(LocalCardSnapshot card) =>
        card.Pin2RequiresChangeBeforeSigning
        || (
            card.IdentityKey is string key
            && string.Equals(key, this.pin2ChangeRequiredCardKey, StringComparison.Ordinal)
        );

    private bool SigningBlockedByInitialPin2() =>
        this.localCard is LocalCardSnapshot card
        && this.IsLocallyBlockedByInitialPin2(card)
        && !card.NeedsRecovery;

    private bool CanSignNow()
    {
        if (this.localCard is LocalCardSnapshot card)
        {
            return card.CanSign && !this.IsLocallyBlockedByInitialPin2(card);
        }

        if (this.selectedReader is not null || this.contactlessReaderWithoutCan is not null)
        {
            return false;
        }

        return this.remoteIdentity is { Card: DisplayedCard.Signing, Target: not null };
    }

    private void SetIdentityDisplay(string text, Brush? foreground, bool interactive)
    {
        this.IdentityLabelText.Text = text;
        this.IdentityLabelText.Foreground = foreground;
        this.IdentityLabelText.Visibility = interactive ? Visibility.Collapsed : Visibility.Visible;
        this.IdentityIcon.Visibility = this.IdentityLabelText.Visibility;
        AutomationProperties.SetName(this.IdentityLabelText, text);

        this.IdentityActionText.Text = text;
        this.IdentityActionText.Foreground = foreground;
        this.IdentityActionButton.Visibility = interactive
            ? Visibility.Visible
            : Visibility.Collapsed;
        this.IdentityActionButton.IsEnabled = interactive;
        AutomationProperties.SetName(this.IdentityActionButton, text);
    }

    private void RefreshUi()
    {
        bool hasStatusMessage =
            this.documentBusy || this.pendingFailure is not null || this.pendingOutcome is not null;

        // Top status / identity box
        this.IdentityContentGrid.Visibility = hasStatusMessage
            ? Visibility.Collapsed
            : Visibility.Visible;
        this.StatusMessageGrid.Visibility = hasStatusMessage
            ? Visibility.Visible
            : Visibility.Collapsed;

        if (this.documentBusy)
        {
            this.StatusSpinner.IsActive = true;
            this.StatusSpinner.Visibility = Visibility.Visible;
            this.StatusOutcomeIcon.Visibility = Visibility.Collapsed;
            this.StatusOkButton.Visibility = Visibility.Collapsed;
        }
        else if (this.pendingFailure is not null)
        {
            this.StatusSpinner.IsActive = false;
            this.StatusSpinner.Visibility = Visibility.Collapsed;
            this.StatusOutcomeIcon.Visibility = Visibility.Collapsed;
            this.StatusMessageText.Text = this.pendingFailure;
            this.StatusMessageText.Foreground = LookupBrush("SystemFillColorCriticalBrush");
            this.StatusOkButton.Visibility = Visibility.Visible;
        }
        else if (this.pendingOutcome is not null)
        {
            this.StatusSpinner.IsActive = false;
            this.StatusSpinner.Visibility = Visibility.Collapsed;
            this.StatusOutcomeIcon.Visibility = Visibility.Visible;
            this.StatusOutcomeIcon.Foreground = LookupBrush("SystemFillColorSuccessBrush");
            this.StatusMessageText.Text = this.pendingOutcome;
            this.StatusMessageText.Foreground = LookupBrush("TextFillColorPrimaryBrush");
            this.StatusOkButton.Visibility = Visibility.Visible;
        }

        // Identity text, icon, and right-hand PIN Codes / Remote Access button
        bool hasLocalReader =
            this.localCard is not null || this.contactlessReaderWithoutCan is not null;
        if (this.localCard is LocalCardSnapshot card)
        {
            string displayLabel = !string.IsNullOrWhiteSpace(card.Person)
                ? card.Person
                : (!string.IsNullOrWhiteSpace(card.Model) ? card.Model : card.Reader);
            this.SetIdentityDisplay(
                displayLabel,
                LookupBrush("TextFillColorPrimaryBrush"),
                interactive: card.LooksUnactivated || card.Travel is not null
            );
            this.ForgetIdentityButton.Visibility = Visibility.Collapsed;
        }
        else if (this.contactlessReaderWithoutCan is not null)
        {
            string label = Strings.Get("ContactlessAccessNumber");
            this.SetIdentityDisplay(
                label,
                LookupBrush("SystemFillColorCautionBrush", OrangeNoticeBrush),
                interactive: true
            );
            this.ForgetIdentityButton.Visibility = this.hasPairing
                ? Visibility.Visible
                : Visibility.Collapsed;
        }
        else if (
            this.remoteIdentity is { Card: DisplayedCard.Present or DisplayedCard.Signing } identity
        )
        {
            this.SetIdentityDisplay(
                identity.DisplayName ?? Strings.Get("PairingDialog/Title"),
                LookupBrush("TextFillColorPrimaryBrush"),
                interactive: identity.Scanner is not null
            );
            this.ForgetIdentityButton.Visibility = Visibility.Visible;
        }
        else if (!this.inventory.SuggestRemoteReader)
        {
            this.SetIdentityDisplay(
                Strings.Get(this.cardUnresponsive ? "CardNotResponding" : "InsertCard"),
                LookupBrush("TextFillColorSecondaryBrush"),
                interactive: false
            );
            this.ForgetIdentityButton.Visibility = this.hasPairing
                ? Visibility.Visible
                : Visibility.Collapsed;
        }
        else
        {
            string label = Strings.Get(
                this.remoteIdentity?.Scanner is not null ? "ScanWithPhone" : "ConnectRemoteReader"
            );
            this.SetIdentityDisplay(
                label,
                LookupBrush("TextFillColorSecondaryBrush"),
                interactive: true
            );
            this.ForgetIdentityButton.Visibility = this.hasPairing
                ? Visibility.Visible
                : Visibility.Collapsed;
        }

        string? hint =
            this.localCard?.Travel is not null
            || (
                !hasLocalReader
                && this.remoteIdentity?.Scanner is not null
                && (
                    this.inventory.SuggestRemoteReader
                    || this.remoteIdentity.Card != DisplayedCard.Unavailable
                )
            )
                ? Strings.Get("ReadTravelDocument")
                : null;
        ToolTipService.SetToolTip(this.IdentityActionButton, hint);
        AutomationProperties.SetHelpText(this.IdentityActionButton, hint ?? string.Empty);
        this.ReaderSelectorBox.IsEnabled = !this.documentBusy;

        bool showPinCodesButton = !hasStatusMessage && hasLocalReader;
        bool showRemoteButton =
            this.inventory.SuggestRemoteReader
            && !hasStatusMessage
            && !hasLocalReader
            && !this.hasPairing;
        this.PinCodesButton.Visibility = showPinCodesButton
            ? Visibility.Visible
            : Visibility.Collapsed;
        this.RemoteAccessButton.Visibility = showRemoteButton
            ? Visibility.Visible
            : Visibility.Collapsed;

        if (showPinCodesButton)
        {
            if (this.localCard?.LooksUnactivated == true)
            {
                this.PinCodesIcon.Foreground = LookupBrush(
                    "SystemFillColorCautionBrush",
                    OrangeNoticeBrush
                );
                string desc = Strings.Get(
                    this.localCard.OrganizationCard
                        ? "OrganisationCardActivationHeading"
                        : "IdentityCardActivationHeading"
                );
                ToolTipService.SetToolTip(this.PinCodesButton, desc);
                AutomationProperties.SetHelpText(this.PinCodesButton, desc);
            }
            else if (this.localCard?.NeedsRecovery == true)
            {
                this.PinCodesIcon.Foreground = LookupBrush("SystemFillColorCriticalBrush");
                string desc = Strings.Get("PinNeedsReset");
                ToolTipService.SetToolTip(this.PinCodesButton, desc);
                AutomationProperties.SetHelpText(this.PinCodesButton, desc);
            }
            else if (
                this.localCard is LocalCardSnapshot currentCard
                && this.IsLocallyBlockedByInitialPin2(currentCard)
            )
            {
                this.PinCodesIcon.Foreground = LookupBrush(
                    "SystemFillColorCautionBrush",
                    OrangeNoticeBrush
                );
                string desc = Strings.Get("Pin2ChangeRequiredText");
                ToolTipService.SetToolTip(this.PinCodesButton, desc);
                AutomationProperties.SetHelpText(this.PinCodesButton, desc);
            }
            else
            {
                this.PinCodesIcon.Foreground = LookupBrush("TextFillColorPrimaryBrush");
                string desc = Strings.Get("PinCodesTitle");
                ToolTipService.SetToolTip(this.PinCodesButton, desc);
                AutomationProperties.SetHelpText(this.PinCodesButton, desc);
            }
        }

        // EstEID 2025 initial PIN 2 notice box
        bool showPin2Notice = !hasStatusMessage && this.SigningBlockedByInitialPin2();
        this.Pin2NoticeBox.Visibility = showPin2Notice ? Visibility.Visible : Visibility.Collapsed;

        // Document queue, format and available actions.
        bool canSign = this.CanSignNow();
        bool hasFiles = this.queuedDocuments.Count > 0;
        this.DropInvitationPanel.Visibility = hasFiles ? Visibility.Collapsed : Visibility.Visible;
        this.DocumentPilePanel.Visibility = hasFiles ? Visibility.Visible : Visibility.Collapsed;
        this.DropInvitationText.Text = Strings.Get(
            canSign ? "DropDocumentsSignOrVerify" : "DropDocumentsVerifyOnly"
        );

        bool showFormatToggle = canSign && this.AllQueuedArePdfs();
        this.FormatPanel.Visibility = showFormatToggle ? Visibility.Visible : Visibility.Collapsed;
        this.FormatPdfRadio.IsEnabled = !this.documentBusy;
        this.FormatAsicERadio.IsEnabled = !this.documentBusy;
        this.updatingFormat = true;
        try
        {
            this.FormatPdfRadio.IsChecked = this.selectedFormat == DocumentFormat.Pades;
            this.FormatAsicERadio.IsChecked = this.selectedFormat == DocumentFormat.AsicE;
        }
        finally
        {
            this.updatingFormat = false;
        }

        this.ActionBar.Visibility = hasFiles ? Visibility.Visible : Visibility.Collapsed;
        this.VerifyActionButton.IsEnabled = hasFiles && !this.documentBusy;
        this.SignActionButton.Visibility = canSign ? Visibility.Visible : Visibility.Collapsed;
        this.SignActionButton.IsEnabled = hasFiles && canSign && !this.documentBusy;
        this.ChooseDocumentsButton.IsEnabled = !this.documentBusy;
        this.AddDocumentsButton.IsEnabled = !this.documentBusy;
        this.ClearDocumentsButton.IsEnabled = !this.documentBusy;
        this.DocumentPileList.IsEnabled = !this.documentBusy;
    }

    private static Brush LookupBrush(string key, Brush? fallback = null) =>
        Application.Current.Resources.TryGetValue(key, out object? resource)
        && resource is Brush brush
            ? brush
            : (
                fallback
                ?? (
                    Application.Current.Resources.TryGetValue(
                        "TextFillColorPrimaryBrush",
                        out object? primary
                    ) && primary is Brush primaryBrush
                        ? primaryBrush
                        : FallbackTextBrush
                )
            );

    private void SetBusy(bool busy)
    {
        this.BusyOverlay.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        this.BusyOverlay.IsHitTestVisible = busy;
    }

    private void ShowInfoBar(InfoBarSeverity severity, string message)
    {
        this.StatusInfoBar.Severity = severity;
        this.StatusInfoBar.Message = message;
        this.StatusInfoBar.IsOpen = true;
    }

    private sealed record RemoteIdentity(
        ulong Handle,
        string? DisplayName,
        PhoneSelection? Target,
        DisplayedCard Card = DisplayedCard.Unavailable,
        ulong? Scanner = null
    );
}
