// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID.Contract.Tests;

using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Xunit;

public sealed class DriverDownloadTests
{
    private static readonly byte[] Arm = "arm64 fixture"u8.ToArray();
    private static readonly byte[] Intel = "x64 fixture"u8.ToArray();

    private static JsonElement Release =>
        JsonSerializer.SerializeToElement(
            new
            {
                version = "26.12.24.930",
                arm64 = Convert.ToHexString(SHA256.HashData(Arm)),
                x64 = Convert.ToHexString(SHA256.HashData(Intel)),
            }
        );

    [Theory]
    [InlineData(Architecture.Arm64, "arm64")]
    [InlineData(Architecture.X64, "x64")]
    public async Task Downloads_only_the_selected_system_package(Architecture os, string platform)
    {
        DriverDownload download = Assert.IsType<DriverDownload>(DriverDownload.Select(os, Release));
        var address = new Uri(
            $"https://refineid.github.io/windows/windows-drivers-stable-{platform}.msi"
        );
        Assert.Equal(address, download.Address);
        byte[] expected = os == Architecture.Arm64 ? Arm : Intel;
        using var client = new HttpClient(new Fixture(address, expected));
        Assert.Equal(expected, await download.FetchAsync(client));
    }

    [Fact]
    public async Task Rejects_the_other_platform_before_saving()
    {
        var download = DriverDownload.Select(Architecture.Arm64, Release)!;
        using var client = new HttpClient(new Fixture(download.Address, Intel, Intel));
        await Assert.ThrowsAsync<InvalidDataException>(() => download.FetchAsync(client));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Uses_the_pinned_release_if_stable_is_missing_or_has_rotated(bool missing)
    {
        var download = DriverDownload.Select(Architecture.Arm64, Release)!;
        using var client = new HttpClient(
            new Fixture(download.Address, missing ? null : Intel, Arm)
        );
        Assert.Equal(Arm, await download.FetchAsync(client));
    }

    [Theory]
    [InlineData(Architecture.X86)]
    [InlineData(Architecture.Arm)]
    public void Unsupported_systems_never_fall_back_to_x64(Architecture os)
    {
        Assert.Null(DriverDownload.Select(os, Release));
    }

    [Theory]
    [InlineData("", "")]
    [InlineData("26.12.24.930", "")]
    [InlineData("26.12.24.930", "bad digest")]
    [InlineData("../other", "")]
    public void Missing_or_invalid_release_hides_the_action(string version, string arm64)
    {
        var release = JsonSerializer.SerializeToElement(new { version, arm64 });
        Assert.Null(DriverDownload.Select(Architecture.Arm64, release));
    }

    [Fact]
    public void Both_architectures_have_the_same_release_availability()
    {
        using Stream input = typeof(DriverDownload).Assembly.GetManifestResourceStream(
            "RefineID.DriverRelease.json"
        )!;
        using JsonDocument document = JsonDocument.Parse(input);
        JsonElement release = document.RootElement;
        bool published = release.GetProperty("version").GetString() != "";
        Assert.Equal(published, DriverDownload.Select(Architecture.Arm64, release) is not null);
        Assert.Equal(published, DriverDownload.Select(Architecture.X64, release) is not null);
    }

    private sealed class Fixture(Uri address, byte[]? payload, byte[]? fallback = null)
        : HttpMessageHandler
    {
        private int requests;

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            Assert.Equal(HttpMethod.Get, request.Method);
            byte[]? response;
            if (++this.requests == 1)
            {
                Assert.Equal(address, request.RequestUri);
                response = payload;
            }
            else
            {
                Assert.Equal(2, this.requests);
                Assert.NotNull(fallback);
                Assert.Equal(
                    new Uri(
                        "https://github.com/refineid/windows/releases/download/v26.12.24.930/windows-drivers-stable-arm64.msi"
                    ),
                    request.RequestUri
                );
                response = fallback;
            }

            if (response is null)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
            }
            return Task.FromResult(
                new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(response),
                }
            );
        }
    }
}
