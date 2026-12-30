// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
using System.Security.Cryptography.X509Certificates;
using BrowserTls;

using var personal = new X509Store(StoreName.My, StoreLocation.CurrentUser);
personal.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
var certificates = personal.Certificates;
const string DevelopmentCertificate = "1.3.6.1.4.1.311.84.1.1";
var development = certificates
    .OfType<X509Certificate2>()
    .Where(c =>
        c.Subject == "CN=localhost"
        && c.HasPrivateKey
        && c.Extensions[DevelopmentCertificate] != null
        && c.NotAfter > DateTime.Now
        && c.NotBefore <= DateTime.Now
    )
    .ToArray();
if (development is not [var server])
{
    Console.Error.WriteLine(
        "Expected one current ASP.NET Core localhost certificate. Check dotnet dev-certs https."
    );
    Environment.ExitCode = 1;
    return;
}
var protocol = Protocol.Tls12;
if (args is ["--tls13", .. var options])
{
    protocol = Protocol.Tls13;
    args = options;
}
if (args is ["--self-test"])
{
    await Controls.RunAsync(server, protocol);
    return;
}

var warmup = args switch
{
    [] => Warmup.RequestCertificate,
    ["--server-only-warmup"] => Warmup.ServerOnly,
    _ => throw new ArgumentException(
        "Usage: BrowserTls [--tls13] [--self-test | --server-only-warmup]"
    ),
};
var browsers = new[] { Browser.Firefox, Browser.Edge, Browser.Chrome };
await using var lab = new Lab(TestCard.Select(certificates), server, warmup, protocol);
await lab.StartAsync(browsers);
foreach (var browser in browsers)
    Console.WriteLine($"{browser} {lab.Page(browser)}");
Console.WriteLine(
    warmup == Warmup.ServerOnly
        ? "Leave the test card inserted. Press Ctrl+C to stop."
        : "Remove the test card before opening the three pages. Press Ctrl+C to stop."
);
const int LabLifetimeMinutes = 30;
using var lifetime = new CancellationTokenSource(TimeSpan.FromMinutes(LabLifetimeMinutes));
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    lifetime.Cancel();
};
try
{
    await Task.Delay(Timeout.InfiniteTimeSpan, lifetime.Token);
}
catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
