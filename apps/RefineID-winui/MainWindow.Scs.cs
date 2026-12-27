// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Diagnostics.CodeAnalysis;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

internal sealed partial class MainWindow
{
    private ScsHost? scs;
    private bool scsUpdating;
    private bool closing;
    private bool retryEnable;

    private void InitializeScs()
    {
        this.AppVersion.Text = $"RefineID {typeof(MainWindow).Assembly.GetName().Version}";
        this.Closed += this.OnScsClosed;
        this.AppWindow.Closing += (_, e) =>
        {
            if (this.scsUpdating)
            {
                e.Cancel = true;
                this.closing = true;
            }
        };
        _ = this.SetScsAsync(ScsAction.Restore);
    }

    private enum ScsAction
    {
        Restore,
        Enable,
        Disable,
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "A failed listener must leave the settings usable."
    )]
    private async Task SetScsAsync(ScsAction action)
    {
        if (this.scsUpdating || this.closing)
        {
            return;
        }
        this.scsUpdating = true;
        this.ScsToggle.IsEnabled = false;
        this.RetryScsButton.Visibility = Visibility.Collapsed;
        this.ScsError.Visibility = Visibility.Collapsed;
        this.retryEnable = action != ScsAction.Disable;
        bool configured = action == ScsAction.Disable;
        try
        {
            if (action == ScsAction.Disable)
            {
                var host = this.scs;
                this.scs = null;
                await ScsHost.DisableAsync(host).ConfigureAwait(true);
                configured = false;
                return;
            }
            configured = await Task.Run(() => ScsIdentity.Configured).ConfigureAwait(true);
            if (this.closing)
            {
                return;
            }
            if (!configured && action == ScsAction.Restore)
            {
                if (await Task.Run(() => ScsIdentity.HasIdentity).ConfigureAwait(true))
                {
                    this.retryEnable = false;
                    this.ScsFailure("ScsRemoveFailed");
                }
                return;
            }
            if (configured || action == ScsAction.Enable)
            {
                if (!configured)
                {
                    this.SettingsFlyout.Hide();
                    var consent = new ContentDialog
                    {
                        XamlRoot = this.RootFrame.XamlRoot,
                        Title = Strings.Get("ScsService"),
                        Content = Strings.Get("ScsTrust"),
                        PrimaryButtonText = Strings.Get("ScsEnable"),
                        CloseButtonText = Strings.Get("CancelAction"),
                        DefaultButton = ContentDialogButton.Close,
                    };
                    if (await consent.ShowAsync() != ContentDialogResult.Primary || this.closing)
                    {
                        return;
                    }
                }

                ScsHost host = await Task.Run(() =>
                        ScsHost.Start(
                            configured ? ScsIdentity.Restore : ScsIdentity.Enable,
                            this.RequestPinAsync,
                            this.ReportPinFailure
                        )
                    )
                    .ConfigureAwait(true);
                if (this.closing)
                {
                    await host.DisposeAsync().ConfigureAwait(true);
                    return;
                }
                this.scs = host;
                configured = true;
                _ = this.ObserveScsAsync(host);
            }
        }
        catch (Exception error)
        {
            if (action == ScsAction.Disable)
            {
                try
                {
                    configured = ScsIdentity.Configured;
                }
                catch (Exception)
                {
                    // Keep the switch on if we cannot confirm the service is disabled.
                }
            }
            this.ScsFailure(
                error is SocketException ? "ScsPortBusy"
                : action == ScsAction.Disable ? "ScsRemoveFailed"
                : "ScsStartFailed"
            );
        }
        finally
        {
            this.ScsToggle.IsOn = configured;
            this.ScsToggle.OnContent = Strings.Get(this.scs is null ? "ScsStopped" : "ScsRunning");
            this.ScsToggle.IsEnabled = true;
            this.scsUpdating = false;
            if (this.closing)
            {
                this.Close();
            }
            else if (action == ScsAction.Enable && !this.SettingsFlyout.IsOpen)
            {
                this.SettingsFlyout.ShowAt(this.SettingsButton);
            }
        }
    }

    private void ScsFailure(string resource)
    {
        this.ScsToggle.OnContent = Strings.Get("ScsStopped");
        this.ScsError.Text = Strings.Get(resource);
        this.ScsError.Visibility = Visibility.Visible;
        this.RetryScsButton.Visibility = Visibility.Visible;
    }

    [SuppressMessage(
        "Design",
        "CA1031:Do not catch general exception types",
        Justification = "A lost listener has a localized retry action."
    )]
    private async Task ObserveScsAsync(ScsHost host)
    {
        try
        {
            await host.Completion.ConfigureAwait(true);
        }
        catch (Exception)
        { /* Stop below and release the socket. */
        }
        if (this.scs != host || this.closing)
        {
            return;
        }
        try
        {
            await this.StopScsAsync().ConfigureAwait(true);
        }
        catch (Exception)
        { /* The same fault is reported by disposal. */
        }
        this.ScsFailure("ScsStartFailed");
    }

    private async Task StopScsAsync()
    {
        var host = this.scs;
        this.scs = null;
        if (host is not null)
        {
            await host.DisposeAsync().ConfigureAwait(true);
        }
    }

    private void ScsToggle_Toggled(object sender, RoutedEventArgs args)
    {
        if (!this.scsUpdating)
        {
            _ = this.SetScsAsync(this.ScsToggle.IsOn ? ScsAction.Enable : ScsAction.Disable);
        }
    }

    private void RetryScs_Click(object sender, RoutedEventArgs args) =>
        _ = this.SetScsAsync(this.retryEnable ? ScsAction.Enable : ScsAction.Disable);

    private void OnScsClosed(object sender, WindowEventArgs args)
    {
        this.closing = true;
        _ = this.StopScsAsync();
    }

    private async Task<byte[]?> RequestPinAsync(ScsRequest request, CancellationToken token)
    {
        var result = new TaskCompletionSource<byte[]?>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        using var cancel = token.Register(() => result.TrySetResult(null));
        if (
            !this.DispatcherQueue.TryEnqueue(async () =>
            {
                try
                {
                    if (!this.closing && !token.IsCancellationRequested)
                    {
                        byte[]? answer = await this.ConsentAsync(request, token)
                            .ConfigureAwait(true);
                        if (!result.TrySetResult(answer) && answer != null)
                        {
                            CryptographicOperations.ZeroMemory(answer);
                        }
                    }
                }
                catch (Exception error)
                    when (error
                            is InvalidOperationException
                                or System.Runtime.InteropServices.COMException
                    )
                {
                    // A modal operation already owns this window. Refuse rather than queue a PIN.
                }
                finally
                {
                    result.TrySetResult(null);
                }
            })
        )
        {
            result.TrySetResult(null);
        }
        return await result.Task.ConfigureAwait(false);
    }

    private void ReportPinFailure(PinSlot slot, ScsFeedback status, byte remaining)
    {
        this.DispatcherQueue.TryEnqueue(async () =>
        {
            if (this.closing)
            {
                return;
            }
            string message = status switch
            {
                ScsFeedback.Invalid => "ScsInvalidPin",
                ScsFeedback.Wrong => "ScsWrongPin",
                ScsFeedback.Blocked => "ScsBlockedPin",
                ScsFeedback.Protected => "ScsProtectedPin",
                _ => "ScsPinUnavailable",
            };
            var warning = new ContentDialog
            {
                XamlRoot = this.RootFrame.XamlRoot,
                Title = slot == PinSlot.Pin1 ? "PIN1" : "PIN2",
                Content = Strings
                    .Get(message)
                    .Replace(
                        "{count}",
                        remaining.ToString(System.Globalization.CultureInfo.CurrentCulture),
                        StringComparison.Ordinal
                    ),
                CloseButtonText = Strings.Get("OkAction"),
            };
            try
            {
                await warning.ShowAsync();
            }
            catch (Exception error)
                when (error
                        is InvalidOperationException
                            or System.Runtime.InteropServices.COMException
                )
            {
                // Another dialog already owns this window.
            }
        });
    }

    private async Task<byte[]?> ConsentAsync(ScsRequest request, CancellationToken token)
    {
        var pin = new PasswordBox
        {
            Header = request.PinSlot == PinSlot.Pin1 ? "PIN1" : "PIN2",
            PasswordRevealMode = PasswordRevealMode.Hidden,
            MaxLength = request.PinCapacity,
        };
        var body = new StackPanel { Spacing = 12 };
        body.Children.Add(
            new TextBlock
            {
                Text = Strings
                    .Get("ScsReportedSite")
                    .Replace("{site}", request.Origin, StringComparison.Ordinal),
                TextWrapping = TextWrapping.Wrap,
                IsTextSelectionEnabled = true,
            }
        );
        body.Children.Add(pin);
        var dialog = new ContentDialog
        {
            XamlRoot = this.RootFrame.XamlRoot,
            Title = Strings.Get(
                request.Operation switch
                {
                    ScsOperation.Handshake => "ScsHandshake",
                    ScsOperation.Authenticate => "ScsAuthenticate",
                    ScsOperation.Cms => "ScsCmsSignature",
                    _ => "ScsSignature",
                }
            ),
            Content = body,
            PrimaryButtonText = Strings.Get(
                request.Operation == ScsOperation.Handshake ? "ScsApprove"
                : request.PinSlot == PinSlot.Pin1 ? "ScsAuthenticate"
                : "ScsSign"
            ),
            CloseButtonText = Strings.Get("CancelAction"),
            DefaultButton = ContentDialogButton.Close,
        };
        using var cancel = token.Register(() => this.DispatcherQueue.TryEnqueue(dialog.Hide));
        try
        {
            if (
                token.IsCancellationRequested
                || await dialog.ShowAsync() != ContentDialogResult.Primary
                || token.IsCancellationRequested
            )
            {
                return null;
            }
            return Encoding.UTF8.GetBytes(pin.Password);
        }
        finally
        {
            pin.Password = string.Empty;
        }
    }
}
