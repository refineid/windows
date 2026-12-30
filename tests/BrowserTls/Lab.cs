// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
namespace BrowserTls;

using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;

// Distinct ports prevent sharing one HTTP/1.1 connection across treatments.
// Browsers can still share selection state. The page requests no certificate.
internal sealed class Lab(TestCard card, X509Certificate2 server, Warmup warmup, Protocol version)
    : IAsyncDisposable
{
    private readonly List<WebApplication> hosts = [];
    private readonly string run = Guid.NewGuid().ToString("N");
    private readonly Dictionary<(Browser, Mode), Uri> origins = [];
    private Uri? page;

    private WebApplication CreateHost(Trial? trial)
    {
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.WebHost.UseKestrel(options =>
        {
            options.AddServerHeader = false;
            const int KeepAliveMinutes = 5;
            options.Limits.KeepAliveTimeout = TimeSpan.FromMinutes(KeepAliveMinutes);
            options.Listen(
                IPAddress.Loopback,
                0,
                listen =>
                {
                    listen.Protocols = HttpProtocols.Http1;
                    listen.UseHttps(https =>
                    {
                        https.ServerCertificate = server;
                        https.SslProtocols = version.Protocols;
                        https.ClientCertificateMode = trial is not null
                            ? ClientCertificateMode.AllowCertificate
                            : ClientCertificateMode.NoCertificate;
                        https.ClientCertificateValidation = (leaf, _, _) => card.Matches(leaf);
                        https.OnAuthenticate = (connection, tls) =>
                        {
                            tls.AllowTlsResume = false;
                            tls.AllowRenegotiation = false;
                            if (trial is not null)
                            {
                                var handshake = trial.HandshakeStarted();
                                connection.Features.Set(handshake);
                                tls.ClientCertificateRequired = handshake.RequestCertificate;
                                tls.CertificateChainPolicy = new X509ChainPolicy
                                {
                                    DisableCertificateDownloads = true,
                                    RevocationMode = X509RevocationMode.NoCheck,
                                };
                            }
                        };
                    });
                }
            );
        });
        builder.Services.AddRouting();
        var app = builder.Build();
        this.hosts.Add(app);
        app.Use(
            async (http, next) =>
            {
                if (
                    !HttpMethods.IsGet(http.Request.Method)
                    || http.Request.Host.Host != "localhost"
                    || http.Request.Host.Port != http.Connection.LocalPort
                )
                {
                    http.Response.StatusCode = StatusCodes.Status400BadRequest;
                    return;
                }
                http.Response.Headers.CacheControl = "no-store";
                http.Response.Headers["Referrer-Policy"] = "no-referrer";
                await next();
            }
        );
        return app;
    }

    private static async Task<Uri> StartHost(WebApplication app)
    {
        await app.StartAsync();
        return new UriBuilder(app.Urls.Single()) { Host = "localhost" }.Uri;
    }

    internal async Task StartAsync(IReadOnlyCollection<Browser> browsers)
    {
        var control = this.CreateHost(null);
        using var source = new StreamReader(
            typeof(Lab).Assembly.GetManifestResourceStream("BrowserTls.Probe.html")!
        );
        var template = await source.ReadToEndAsync();
        foreach (var browser in browsers)
        {
            control.MapGet(
                $"/{this.run}/{browser}",
                (HttpContext http) =>
                {
                    http.Response.Headers.ContentSecurityPolicy =
                        $"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src {string.Join(" ", Enum.GetValues<Mode>().Select(mode => this.origins[(browser, mode)]))}; frame-ancestors 'none'; base-uri 'none'";
                    var html = template;
                    foreach (var mode in Enum.GetValues<Mode>())
                        html = html.Replace($"@{mode}@", this.Endpoint(browser, mode).AbsoluteUri);
                    return Results.Content(
                        html.Replace("@Browser@", browser.ToString())
                            .Replace("@Protocol@", version.Label)
                            .Replace(
                                "@Instruction@",
                                warmup == Warmup.ServerOnly
                                    ? "Leave the card inserted"
                                    : "Insert the card and wait ten seconds"
                            ),
                        "text/html"
                    );
                }
            );
        }
        foreach (var mode in Enum.GetValues<Mode>())
        {
            foreach (var browser in browsers)
            {
                var trial = new Trial(mode, warmup);
                var host = this.CreateHost(trial);
                foreach (var phase in Enum.GetValues<Phase>())
                    host.MapGet(
                        $"/{this.run}/{browser}/{phase}",
                        (Func<HttpContext, Task<IResult>>)(
                            http => this.Measure(http, trial, browser, mode, phase)
                        )
                    );
                this.origins.Add((browser, mode), await StartHost(host));
            }
        }
        this.page = await StartHost(control);
    }

    internal Uri Page(Browser browser) => new(this.page!, $"{this.run}/{browser}");

    internal Uri Endpoint(Browser browser, Mode mode) =>
        new(this.origins[(browser, mode)], $"{this.run}/{browser}/");

    private async Task<IResult> Measure(
        HttpContext http,
        Trial trial,
        Browser browser,
        Mode mode,
        Phase phase
    )
    {
        if (http.Request.Headers.Origin != this.page!.GetLeftPart(UriPartial.Authority))
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        http.Response.Headers.AccessControlAllowOrigin = this.page.GetLeftPart(
            UriPartial.Authority
        );
        http.Response.Headers.AccessControlAllowCredentials = "true";
        if (mode == Mode.Close)
            http.Response.Headers.Connection = "close";
        var leaf = await http.Connection.GetClientCertificateAsync();
        var peer = leaf is null ? Peer.Anonymous : Peer.Matched;
        var negotiated = http.Features.Get<ITlsHandshakeFeature>()?.Protocol;
        if (negotiated != version.Protocols)
            return Results.Problem("Negotiated protocol did not match the test.");
        var handshake = http.Features.Get<Handshake>();
        if (handshake is null)
            return Results.Problem("No handshake observation.");
        var sample = trial.Observe(phase, http.Connection.Id, peer, handshake);
        if (sample is null)
            return Results.Conflict();
        var row =
            $"{browser} {mode} {phase} {sample.Link} {peer} tls={negotiated} request={handshake.RequestCertificate} connection={http.Connection.Id}";
        Console.WriteLine(row);
        return Results.Text($"{sample.Link} · {peer}");
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var host in this.hosts)
            await host.DisposeAsync();
    }
}
