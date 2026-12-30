// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID.Contract.Tests;

using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Xunit;

public sealed class DriverDownloadTests
{
    // Independent size limits for the manifest and its installer.
    private const int ManifestLimitBytes = 256;
    private const int InstallerLimitBytes = 16 * 1024 * 1024;
    private const int ManifestAndInstallerRequests = 2;

    private const string Root = "https://refineid.github.io/windows/";
    private static readonly byte[] Arm = "arm64 fixture"u8.ToArray();
    private static readonly byte[] Intel = "x64 fixture"u8.ToArray();
    private static readonly string ArmLine =
        Convert.ToHexStringLower(SHA256.HashData(Arm)) + "  windows-drivers-nightly-arm64.msi";
    private static readonly string IntelLine =
        Convert.ToHexStringLower(SHA256.HashData(Intel)) + "  windows-drivers-nightly-x64.msi";
    private static readonly string Manifest = $"{ArmLine}\n{IntelLine}\n";

    [Theory]
    [InlineData(Architecture.Arm64, "arm64")]
    [InlineData(Architecture.X64, "x64")]
    public async Task Downloads_only_the_native_installer(Architecture os, string platform)
    {
        var download = Assert.IsType<DriverDownload>(DriverDownload.Select(os));
        Assert.Equal(new Uri($"{Root}windows-drivers-nightly-{platform}.msi"), download.Address);
        Assert.Equal($"windows-drivers-nightly-unsigned-{platform}", download.SuggestedFileName);
        byte[] expected = os == Architecture.Arm64 ? Arm : Intel;
        foreach (string sums in new[] { Manifest, $"{IntelLine}\r\n{ArmLine}\r\n" })
        {
            using var client = new HttpClient(new Fixture(sums, download.Address, expected));
            Assert.Equal(expected, await download.FetchAsync(client));
        }
    }

    [Fact]
#if REFINEID_STORE && TEST_DRIVER_APPROVAL
    public void Store_uses_the_embedded_approval_for_the_host()
    {
        var platform = RuntimeInformation.OSArchitecture switch
        {
            Architecture.Arm64 => "arm64",
            Architecture.X64 => "x64",
            _ => null,
        };
        var download = DriverDownload.ForThisComputer();
        if (platform is null)
        {
            Assert.Null(download);
            return;
        }
        Assert.NotNull(download);
        Assert.True(download.IsSignedRelease);
        Assert.Equal(
            new Uri(
                $"https://github.com/refineid/windows/releases/download/v26.12.24.930/windows-drivers-stable-{platform}.msi"
            ),
            download.Address
        );
    }
#elif REFINEID_STORE
    public void Store_without_an_embedded_approval_never_falls_back_to_nightlies()
    {
        Assert.Null(DriverDownload.ForThisComputer());
    }
#else
    public void The_host_os_determines_the_driver_even_under_emulation()
    {
        string? platform = RuntimeInformation.OSArchitecture switch
        {
            Architecture.Arm64 => "arm64",
            Architecture.X64 => "x64",
            _ => null,
        };
        Uri? expected = platform is null
            ? null
            : new Uri($"{Root}windows-drivers-nightly-{platform}.msi");
        Assert.Equal(expected, DriverDownload.ForThisComputer()?.Address);
    }
#endif

    [Theory]
    [InlineData(Architecture.X86)]
    [InlineData(Architecture.Arm)]
    public void Unsupported_architectures_have_no_action(Architecture os)
    {
        Assert.Null(DriverDownload.Select(os));
    }

    [Fact]
    public async Task Rejects_swapped_and_stale_packages()
    {
        var download = DriverDownload.Select(Architecture.Arm64)!;
        foreach (
            byte[] bytes in new[] { Intel, "old arm package"u8.ToArray(), Array.Empty<byte>() }
        )
        {
            using var client = new HttpClient(new Fixture(Manifest, download.Address, bytes));
            await Assert.ThrowsAsync<InvalidDataException>(() => download.FetchAsync(client));
        }
    }

    [Fact]
    public async Task Rejects_invalid_checksums_before_requesting_the_installer()
    {
        var download = DriverDownload.Select(Architecture.Arm64)!;
        string[] invalid =
        [
            "",
            ArmLine + "\n",
            Manifest.TrimEnd(),
            Manifest + "\n",
            $"{ArmLine}\n{ArmLine}\n",
            $"{ArmLine}\n{ArmLine.Replace("arm64", "x64")}\n",
            Manifest.Replace("x64", "../x64"),
            Manifest.Replace("  ", " "),
            Manifest.Replace("  ", "\t "),
            Manifest.Replace(IntelLine, "z" + IntelLine[1..]),
            Manifest.Replace(
                ArmLine[..ArmLine.IndexOf(' ')],
                ArmLine[..ArmLine.IndexOf(' ')].ToUpperInvariant()
            ),
        ];
        foreach (string sums in invalid)
        {
            using var client = new HttpClient(new Fixture(sums));
            await Assert.ThrowsAsync<InvalidDataException>(() => download.FetchAsync(client));
        }
    }

    [Theory]
    [InlineData(HttpStatusCode.Redirect)]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.PartialContent)]
    public async Task Rejects_unavailable_or_redirected_responses(HttpStatusCode status)
    {
        var download = DriverDownload.Select(Architecture.X64)!;
        using var sums = new HttpClient(new Fixture(Manifest, sumsStatus: status));
        await Assert.ThrowsAsync<HttpRequestException>(() => download.FetchAsync(sums));
        using var installer = new HttpClient(
            new Fixture(Manifest, download.Address, Intel, installerStatus: status)
        );
        await Assert.ThrowsAsync<HttpRequestException>(() => download.FetchAsync(installer));
    }

    [Fact]
    public async Task Bounds_both_downloads()
    {
        var download = DriverDownload.Select(Architecture.X64)!;
        using var sums = new HttpClient(new Fixture(new string('a', ManifestLimitBytes + 1)));
        await Assert.ThrowsAsync<HttpRequestException>(() => download.FetchAsync(sums));
        using var installer = new HttpClient(
            new Fixture(Manifest, download.Address, new byte[InstallerLimitBytes + 1])
        );
        await Assert.ThrowsAsync<HttpRequestException>(() => download.FetchAsync(installer));
    }

    [Fact]
    public async Task Marks_the_saved_msi_as_an_internet_download()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var download = DriverDownload.Select(Architecture.Arm64)!;
        DirectoryInfo directory = Directory.CreateTempSubdirectory();
        try
        {
            string path = Path.Combine(directory.FullName, download.SuggestedFileName + ".msi");
            await File.WriteAllBytesAsync(path, new byte[Arm.Length + 1]);
            await download.SaveAsync(path, Arm);
            Assert.Equal(Arm, await File.ReadAllBytesAsync(path));
            string zone = await File.ReadAllTextAsync(path + ":Zone.Identifier");
            Assert.Contains("ZoneId=3", zone);
            Assert.Contains($"HostUrl={download.Address.AbsoluteUri}", zone);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task Failed_replacement_preserves_the_previous_download_and_cleans_up()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var download = DriverDownload.Select(Architecture.X64)!;
        DirectoryInfo directory = Directory.CreateTempSubdirectory();
        try
        {
            string path = Path.Combine(directory.FullName, download.SuggestedFileName + ".msi");
            await File.WriteAllTextAsync(path, "previous");
            using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                Exception? failure = await Record.ExceptionAsync(() =>
                    download.SaveAsync(path, Intel)
                );
                Assert.True(failure is IOException or UnauthorizedAccessException);
            }
            Assert.Equal("previous", await File.ReadAllTextAsync(path));
            Assert.False(File.Exists(path + ":Zone.Identifier"));
            Assert.Single(directory.GetFiles());
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private sealed class Fixture(
        string checksums,
        Uri? address = null,
        byte[]? payload = null,
        HttpStatusCode sumsStatus = HttpStatusCode.OK,
        HttpStatusCode installerStatus = HttpStatusCode.OK
    ) : HttpMessageHandler
    {
        private int requests;

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            Assert.Equal(HttpMethod.Get, request.Method);
            bool manifest = ++this.requests == 1;
            Assert.True(this.requests <= ManifestAndInstallerRequests);
            Assert.Equal(manifest ? new Uri(Root + "SHA256SUMS") : address, request.RequestUri);
            return Task.FromResult(
                new HttpResponseMessage(manifest ? sumsStatus : installerStatus)
                {
                    Content = new ByteArrayContent(
                        manifest ? Encoding.ASCII.GetBytes(checksums) : payload!
                    ),
                }
            );
        }
    }
}
