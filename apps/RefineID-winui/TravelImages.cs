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

internal sealed partial class TravelWindow
{
    private readonly record struct PreviewSize(double Width, double Height);

    private static readonly PreviewSize PortraitSize = new(158, 200);
    private static readonly PreviewSize SignatureSize = new(224, 68);
    private const double PreviewCornerRadius = 8;

    private readonly Action<string> exportError;
    private CancellationTokenSource? encoding;

    private void ThemeChanged(FrameworkElement sender, object args)
    {
        if (!this.active)
        {
            return;
        }
        this.AppWindow.TitleBar.PreferredTheme =
            this.Surface.ActualTheme == ElementTheme.Dark
                ? Microsoft.UI.Windowing.TitleBarTheme.Dark
                : Microsoft.UI.Windowing.TitleBarTheme.Light;
        if (this.SignatureButton.Tag is WriteableBitmap original)
        {
            this.RenderPreview(this.SignatureButton, original, TravelPart.Signature);
        }
    }

    private void ClearImages()
    {
        foreach (var button in new[] { this.PortraitButton, this.SignatureButton })
        {
            if (button.Tag is WriteableBitmap original)
            {
                using var stream = original.PixelBuffer.AsStream();
                var blankRow = new byte[checked(original.PixelWidth * sizeof(uint))];
                for (int y = 0; y < original.PixelHeight; y++)
                {
                    stream.Write(blankRow);
                }
            }
            button.Tag = null;
            button.Flyout = null;
            button.ContextFlyout = null;
        }
    }

    private void RenderPreview(Button button, WriteableBitmap original, TravelPart part)
    {
        var color = ((SolidColorBrush)this.Holder.Foreground).Color;
        uint ink = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian([
            byte.MaxValue,
            color.R,
            color.G,
            color.B,
        ]);
        var pixels = original.PixelBuffer.ToArray();
        try
        {
            if (
                NativeRappService.Preview(
                    pixels,
                    (nuint)pixels.Length,
                    (nuint)original.PixelWidth,
                    (nuint)original.PixelHeight,
                    (byte)part,
                    ink
                ) == 0
            )
            {
                throw new IOException("Invalid preview");
            }
            var preview = new WriteableBitmap(original.PixelWidth, original.PixelHeight);
            using (var stream = preview.PixelBuffer.AsStream())
            {
                stream.Write(pixels);
            }
            preview.Invalidate();
            PreviewSize size = part == TravelPart.Portrait ? PortraitSize : SignatureSize;
            button.Content = new Image
            {
                Source = preview,
                MaxWidth = size.Width,
                MaxHeight = size.Height,
                Stretch = Stretch.Uniform,
            };
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(pixels);
        }
    }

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
        button.Tag = bitmap;
        this.RenderPreview(button, bitmap, part);
        button.Style = (Style)Application.Current.Resources["SubtleButtonStyle"];
        button.BorderThickness = new Thickness(0);
        button.CornerRadius = new CornerRadius(PreviewCornerRadius);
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
            || button.Tag is not WriteableBitmap bitmap
            || this.details is null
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
                var part = ReferenceEquals(button, this.PortraitButton)
                    ? TravelPart.Portrait
                    : TravelPart.Signature;
                string name =
                    this.source is LocalTravelSource ? this.details!.ExportName(part)
                    : part == TravelPart.Portrait ? "Portrait.png"
                    : "Signature.png";
                if (!this.KeepOpenOnDeactivation)
                {
                    // A foreground-only view hands off just the chosen PNG.
                    this.encoding = null;
                    this.Dismiss();
                }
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
        AppPickers.FileSavePicker picker = new(
            this.active ? this.AppWindow.Id : this.window.AppWindow.Id
        )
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
