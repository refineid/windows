// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.WindowsRuntime;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.ApplicationModel.DataTransfer;
using Windows.Graphics.Imaging;
using Windows.Storage;
using Windows.Storage.Streams;
using AppPickers = Microsoft.Windows.Storage.Pickers;

internal sealed partial class TravelDialog
{
    private readonly record struct PreviewSize(
        double Width,
        double HeightDivisor,
        double MinimumHeight,
        double MaximumHeight
    )
    {
        internal double HeightFor(double available) =>
            Math.Clamp(available / HeightDivisor, MinimumHeight, MaximumHeight);
    }

    private static readonly PreviewSize PortraitSize = new(156, 4, 96, 192);
    private static readonly PreviewSize SignatureSize = new(192, 12, 32, 68);
    private readonly Action<string> exportError;
    private CancellationTokenSource? encoding;

    private void ShowImage(TravelPart part, TravelPixels result)
    {
        bool portrait = part == TravelPart.Portrait;
        var button = portrait ? this.PortraitButton : this.SignatureButton;
        var bitmap = new WriteableBitmap(result.Width, result.Height);
        using (var stream = bitmap.PixelBuffer.AsStream())
        {
            stream.Write(result.Pixels);
        }
        bitmap.Invalidate();

        var menu = new MenuFlyout();
        var copy = new MenuFlyoutItem
        {
            Text = Strings.Get("TravelCopy"),
            Icon = new SymbolIcon(Symbol.Copy),
        };
        var save = new MenuFlyoutItem
        {
            Text = Strings.Get("TravelSaveAs"),
            Icon = new SymbolIcon(Symbol.Save),
        };
        copy.Click += async (_, _) =>
            await this.ExportAsync(button, saveAs: false).ConfigureAwait(true);
        save.Click += async (_, _) =>
            await this.ExportAsync(button, saveAs: true).ConfigureAwait(true);
        menu.Items.Add(copy);
        menu.Items.Add(save);

        button.Click -= this.Media_Click;
        // Reserve two thirds of the window for the holder, fields and native dialog controls.
        PreviewSize size = portrait ? PortraitSize : SignatureSize;
        double height = this.window.Content.ActualSize.Y;
        button.Content = new Image
        {
            Source = bitmap,
            MaxWidth = size.Width,
            MaxHeight = size.HeightFor(height),
            Stretch = Stretch.Uniform,
        };
        AutomationProperties.SetName(
            button,
            Strings.Get(portrait ? "TravelPhoto" : "TravelSignature")
        );
        button.Padding = new Thickness(0);
        button.Flyout = button.ContextFlyout = menu;
    }

    private async Task ExportAsync(Button button, bool saveAs)
    {
        if (
            this.encoding is not null
            || this.reading
            || !this.CheckScanner()
            || button.Content is not Image { Source: WriteableBitmap bitmap }
        )
        {
            return;
        }
        this.Status.Visibility = Visibility.Collapsed;
        string failure = saveAs ? "TravelSaveFailed" : "TravelCopyFailed";
        using var lifetime = new CancellationTokenSource();
        this.encoding = lifetime;
        this.SetReading(false);
        try
        {
            using var png = new InMemoryRandomAccessStream();
            await EncodeAsync(bitmap, png, lifetime.Token).ConfigureAwait(true);
            if (!await this.CheckSourceAsync().ConfigureAwait(true))
            {
                return;
            }
            if (saveAs)
            {
                if (!this.KeepOpenOnDeactivation)
                {
                    // A foreground-only view hands off just the chosen PNG.
                    this.encoding = null;
                    this.Dismiss();
                }
                var name = ReferenceEquals(button, this.PortraitButton)
                    ? "Photo.png"
                    : "Signature.png";
                await this.SaveAsync(png, name, lifetime.Token).ConfigureAwait(true);
            }
            else
            {
                var data = new DataPackage();
                data.SetBitmap(RandomAccessStreamReference.CreateFromStream(png));
                var options = new ClipboardContentOptions
                {
                    IsAllowedInHistory = false,
                    IsRoamable = false,
                };
                if (Clipboard.SetContentWithOptions(data, options))
                {
                    failure = "TravelCopyTemporary";
                    Clipboard.Flush();
                }
                else
                {
                    this.ShowMessage("TravelCopyFailed");
                }
            }
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested)
        {
            // The travel view closed before the handoff.
        }
        catch (Exception error)
            when (error
                    is IOException
                        or UnauthorizedAccessException
                        or ArgumentException
                        or COMException
                        or InvalidOperationException
                        or NotSupportedException
            )
        {
            this.ReportExportError(failure);
        }
        finally
        {
            this.encoding = null;
            this.SetReading(false);
        }
    }

    private static async Task EncodeAsync(
        WriteableBitmap bitmap,
        InMemoryRandomAccessStream png,
        CancellationToken token
    )
    {
        token.ThrowIfCancellationRequested();
        var encoder = await BitmapEncoder
            .CreateAsync(BitmapEncoder.PngEncoderId, png)
            .AsTask(token)
            .ConfigureAwait(true);
        token.ThrowIfCancellationRequested();
        using var source = SoftwareBitmap.CreateCopyFromBuffer(
            bitmap.PixelBuffer,
            BitmapPixelFormat.Bgra8,
            bitmap.PixelWidth,
            bitmap.PixelHeight,
            BitmapAlphaMode.Ignore
        );
        encoder.SetSoftwareBitmap(source);
        await encoder.FlushAsync().AsTask(token).ConfigureAwait(true);
        png.Seek(0);
    }

    private void ReportExportError(string key)
    {
        if (this.active)
        {
            this.ShowMessage(key);
        }
        else
        {
            this.exportError(Strings.Get(key));
        }
    }

    private async Task SaveAsync(IRandomAccessStream png, string name, CancellationToken token)
    {
        AppPickers.FileSavePicker picker = new(this.window.AppWindow.Id)
        {
            SuggestedFileName = name,
            DefaultFileExtension = ".png",
            ShowOverwritePrompt = false,
        };
        picker.FileTypeChoices.Add("PNG", new List<string> { ".png" });
        var file = await picker.PickSaveFileAsync().AsTask(token).ConfigureAwait(true);
        if (file is null)
        {
            return;
        }
        if (this.KeepOpenOnDeactivation && !await this.CheckSourceAsync().ConfigureAwait(true))
        {
            return;
        }
        if (
            !string.Equals(Path.GetExtension(file.Path), ".png", StringComparison.OrdinalIgnoreCase)
        )
        {
            throw new IOException();
        }
        string path = file.Path;
        var folder = await StorageFolder.GetFolderFromPathAsync(Path.GetDirectoryName(path)!);
        token.ThrowIfCancellationRequested();
        StorageFile target;
        try
        {
            target = await folder.CreateFileAsync(
                Path.GetFileName(path),
                CreationCollisionOption.FailIfExists
            );
        }
        catch (Exception error) when ((error is IOException or COMException) && File.Exists(path))
        {
            this.ReportExportError("FileAlreadyExists");
            return;
        }
        using var transaction = await target
            .OpenTransactedWriteAsync()
            .AsTask(token)
            .ConfigureAwait(true);
        await RandomAccessStream
            .CopyAsync(png, transaction.Stream)
            .AsTask(token)
            .ConfigureAwait(true);
        if (this.KeepOpenOnDeactivation && !await this.CheckSourceAsync().ConfigureAwait(true))
        {
            return;
        }
        token.ThrowIfCancellationRequested();
        await transaction.CommitAsync();
    }
}
