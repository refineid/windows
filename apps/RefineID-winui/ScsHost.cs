// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

internal sealed class ScsHost : IAsyncDisposable
{
    // Allow browser preconnects while one site awaits consent. Core allows
    // one signing operation. Every connection carries exactly one request.
    private const int ClientLimit = 4;
    private const int ReadSize = 16 * 1024;
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan ConsentTimeout = TimeSpan.FromMinutes(2);
    private readonly CancellationTokenSource lifetime = new();
    private readonly Socket server;
    private readonly Mutex lease;
    private readonly X509Certificate2 certificate;
    private readonly ScsNative core;
    private readonly Func<ScsRequest, CancellationToken, Task<byte[]?>> requestPin;
    private readonly Task loop;

    private ScsHost(
        Socket server,
        Mutex lease,
        X509Certificate2 certificate,
        ScsNative core,
        Func<ScsRequest, CancellationToken, Task<byte[]?>> requestPin
    )
    {
        this.server = server;
        this.lease = lease;
        this.certificate = certificate;
        this.core = core;
        this.requestPin = requestPin;
        this.loop = Task.Run(this.ServeAsync);
    }

    internal Task Completion => this.loop;

    // Keep a second app instance from removing an active server's identity.
    // The last handle releases the name, including on process exit.
    internal static Mutex ClaimIdentity()
    {
        var lease = new Mutex(
            false,
            "RefineID.SCS.Identity",
            new NamedWaitHandleOptions { CurrentUserOnly = true, CurrentSessionOnly = false },
            out bool created
        );
        if (created)
        {
            return lease;
        }
        lease.Dispose();
        throw new SocketException((int)SocketError.AddressAlreadyInUse);
    }

    internal static ScsHost Start(
        Func<X509Certificate2> identity,
        Func<ScsRequest, CancellationToken, Task<byte[]?>> requestPin,
        Action<PinSlot, ScsFeedback, byte>? report,
        Func<long> readerGeneration
    )
    {
        var server = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
        {
            ExclusiveAddressUse = true,
        };
        ScsNative? core = null;
        Mutex? lease = null;
        X509Certificate2? certificate = null;
        try
        {
            server.Bind(new IPEndPoint(IPAddress.Loopback, ScsNative.Port()));
            lease = ClaimIdentity();
            core = new ScsNative(report, readerGeneration);
            server.Listen(ClientLimit);
            certificate = identity();
            return new ScsHost(server, lease, certificate, core, requestPin);
        }
        catch
        {
            server.Dispose();
            core?.Dispose();
            certificate?.Dispose();
            lease?.Dispose();
            throw;
        }
    }

    public ValueTask DisposeAsync() => this.StopAsync(false);

    internal static async Task DisableAsync(ScsHost? host)
    {
        if (host is null)
        {
            using var lease = ClaimIdentity();
            await Task.Run(ScsIdentity.Disable).ConfigureAwait(false);
            return;
        }
        await host.StopAsync(true).ConfigureAwait(false);
    }

    private async ValueTask StopAsync(bool disable)
    {
        await this.lifetime.CancelAsync().ConfigureAwait(false);
        this.server.Dispose();
        try
        {
            try
            {
                if (disable)
                {
                    await Task.Run(ScsIdentity.Disable).ConfigureAwait(false);
                }
            }
            finally
            {
                await this.loop.ConfigureAwait(false);
            }
        }
        finally
        {
            this.core.Dispose();
            this.certificate.Dispose();
            this.lease.Dispose();
            this.lifetime.Dispose();
        }
    }

    private async Task ServeAsync()
    {
        var clients = new List<Task>(ClientLimit);
        var token = this.lifetime.Token;
        try
        {
            while (!token.IsCancellationRequested)
            {
                if (clients.Count == ClientLimit)
                {
                    _ = await Task.WhenAny(clients).ConfigureAwait(false);
                }
                for (int i = clients.Count - 1; i >= 0; i--)
                {
                    if (!clients[i].IsCompleted)
                    {
                        continue;
                    }
                    await clients[i].ConfigureAwait(false);
                    clients.RemoveAt(i);
                }
                Socket client = await this.server.AcceptAsync(token).ConfigureAwait(false);
                clients.Add(
                    Task.Run(() => this.HandleAsync(client, token), CancellationToken.None)
                );
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (SocketException) when (token.IsCancellationRequested) { }
        catch (ObjectDisposedException) when (token.IsCancellationRequested) { }
        finally
        {
            await this.lifetime.CancelAsync().ConfigureAwait(false);
            await Task.WhenAll(clients).ConfigureAwait(false);
        }
    }

    private async Task HandleAsync(Socket client, CancellationToken stopping)
    {
        using (client)
        using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopping))
        using (var connection = new NetworkStream(client))
        using (var tls = new SslStream(connection))
        {
            try
            {
                deadline.CancelAfter(RequestTimeout);
                await tls.AuthenticateAsServerAsync(
                        new SslServerAuthenticationOptions
                        {
                            ServerCertificate = this.certificate,
                            ClientCertificateRequired = false,
                            AllowRenegotiation = false,
                        },
                        deadline.Token
                    )
                    .ConfigureAwait(false);
                await this.ExchangeAsync(tls, deadline).ConfigureAwait(false);
            }
            catch (Exception error)
                when (error
                        is IOException
                            or SocketException
                            or AuthenticationException
                            or OperationCanceledException
                            or InvalidDataException
                )
            {
                // Incomplete, malformed or abandoned requests get no further response.
            }
        }
    }

    private async Task ExchangeAsync(SslStream tls, CancellationTokenSource deadline)
    {
        Task? watching = null;
        try
        {
            using var input = new MemoryStream();
            byte[] chunk = new byte[ReadSize];
            while (true)
            {
                int count = await tls.ReadAsync(chunk, deadline.Token).ConfigureAwait(false);
                if (count == 0)
                {
                    return;
                }
                await input
                    .WriteAsync(chunk.AsMemory(0, count), deadline.Token)
                    .ConfigureAwait(false);
                long generation = this.core.ReaderGeneration;
                byte[]? response = this.core.Dispatch(
                    input.GetBuffer(),
                    checked((int)input.Length),
                    generation,
                    Ask,
                    deadline.Token
                );
                if (response is null)
                {
                    continue;
                }
                if (generation != this.core.ReaderGeneration)
                {
                    return;
                }
                deadline.Token.ThrowIfCancellationRequested();
                await tls.WriteAsync(response, deadline.Token).ConfigureAwait(false);
                return;
            }
        }
        finally
        {
            if (watching is not null)
            {
                await deadline.CancelAsync().ConfigureAwait(false);
                await watching.ConfigureAwait(false);
            }
        }

        Task<byte[]?> Ask(ScsRequest request, CancellationToken token)
        {
            deadline.CancelAfter(ConsentTimeout);
            watching ??= WatchClientAsync(tls, deadline);
            return this.requestPin(request, token);
        }
    }

    // Consent starts only after Core has assembled the entire request. There
    // is no second request on this connection. EOF, an error or more input
    // invalidates consent and the active check before the credential operation.
    internal static async Task WatchClientAsync(Stream stream, CancellationTokenSource deadline)
    {
        try
        {
            _ = await stream.ReadAsync(new byte[1], deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested)
        {
            return;
        }
        catch (Exception error)
            when (error is IOException or SocketException or AuthenticationException) { }
        await deadline.CancelAsync().ConfigureAwait(false);
    }
}
