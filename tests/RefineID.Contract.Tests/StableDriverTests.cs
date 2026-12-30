// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID.Contract.Tests;

using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xunit;

public sealed class StableDriverTests
{
    private static readonly byte[] Arm = "signed-arm-fixture"u8.ToArray();
    private static readonly byte[] Intel = "signed-x64-fixture"u8.ToArray();
    private static readonly string ArmHash = Convert.ToHexString(SHA256.HashData(Arm));
    private static readonly string IntelHash = Convert.ToHexString(SHA256.HashData(Intel));

    private static DriverDownload? Select(
        Architecture os,
        string version = "26.12.24.930",
        string? arm = null,
        string? intel = null
    )
    {
        using var stream = new MemoryStream(
            JsonSerializer.SerializeToUtf8Bytes(
                new
                {
                    version,
                    arm64 = arm ?? ArmHash,
                    x64 = intel ?? IntelHash,
                }
            )
        );
        return DriverDownload.Approved(os, stream);
    }

    [Theory]
    [InlineData(@"\\example.invalid\share\installer.msi")]
    [InlineData(@"\\?\UNC\example.invalid\share\installer.msi")]
    [InlineData("//example.invalid/share/installer.msi")]
    public async Task Network_paths_are_rejected_before_publication(string path)
    {
        var driver = Select(Architecture.X64)!;
        await Assert.ThrowsAsync<InvalidDataException>(() => driver.SaveAsync(path, Intel));
    }

    [Theory]
    [InlineData("24.2.29.0", true)]
    [InlineData("24.2.29.59", true)]
    [InlineData("24.2.29.100", true)]
    [InlineData("99.12.31.2359", true)]
    [InlineData("10.1.1.0", true)]
    [InlineData("9.1.1.0", false)]
    [InlineData("100.1.1.0", false)]
    [InlineData("23.2.29.0", false)]
    [InlineData("24.2.29", false)]
    [InlineData("24.2.29.0000", false)]
    [InlineData("24.2.29.60", false)]
    [InlineData("24.2.29.1260", false)]
    [InlineData("24.2.29.2400", false)]
    [InlineData("24.2.29.12345", false)]
    public void Approval_requires_a_canonical_utc_release_stamp(string text, bool accepted)
    {
        Assert.Equal(accepted, Select(Architecture.X64, text) is not null);
    }

    [Theory]
    [InlineData(Architecture.Arm64, "arm64")]
    [InlineData(Architecture.X64, "x64")]
    public async Task Store_uses_a_versioned_native_asset_and_one_approved_redirect(
        Architecture os,
        string platform
    )
    {
        var driver = Assert.IsType<DriverDownload>(Select(os));
        Assert.True(driver.IsSignedRelease);
        var url = new Uri(
            $"https://github.com/refineid/windows/releases/download/v26.12.24.930/windows-drivers-stable-{platform}.msi"
        );
        Assert.Equal(url, driver.Address);
        Assert.Equal($"windows-drivers-stable-{platform}", driver.SuggestedFileName);
        var expected = os == Architecture.Arm64 ? Arm : Intel;
        using var client = new HttpClient(
            new Fixture(
                url,
                expected,
                new Uri("https://release-assets.githubusercontent.com/asset")
            )
        );
        Assert.Equal(expected, await driver.FetchAsync(client));
    }

    [Fact]
    public void Empty_incomplete_or_ambiguous_approval_disables_the_driver()
    {
        Assert.Null(Select(Architecture.X86));
        Assert.Null(Select(Architecture.Arm64, "", "", ""));
        Assert.Null(Select(Architecture.Arm64, intel: ""));
        Assert.Null(Select(Architecture.X64, arm: IntelHash.ToLowerInvariant()));
        Assert.Null(Select(Architecture.X64, "26.2.29.930"));
        Assert.Null(Select(Architecture.X64, "26.12.24.2360"));
        Assert.Null(Select(Architecture.X64, "26.12.24.0930"));
        Assert.Null(Select(Architecture.X64, arm: new string('z', ArmHash.Length)));
        foreach (
            string value in new[] { "{", "[]", "{}", "{\"version\":1,\"arm64\":true,\"x64\":null}" }
        )
        {
            using var input = new MemoryStream(Encoding.UTF8.GetBytes(value));
            Assert.Null(DriverDownload.Approved(Architecture.X64, input));
        }
    }

    [Fact]
    public async Task A_digest_mismatch_never_falls_back_to_nightly()
    {
        var driver = Select(Architecture.Arm64)!;
        using var client = new HttpClient(new Fixture(driver.Address, Intel));
        await Assert.ThrowsAsync<InvalidDataException>(() => driver.FetchAsync(client));
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            driver.SaveAsync(
                Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".msi"),
                Intel
            )
        );
    }

    [Theory]
    [InlineData("https://example.org/driver.msi")]
    [InlineData("http://release-assets.githubusercontent.com/asset")]
    [InlineData("https://release-assets.githubusercontent.com:8443/asset")]
    public async Task An_unapproved_redirect_cannot_select_another_source(string address)
    {
        var driver = Select(Architecture.X64)!;
        using var client = new HttpClient(new Fixture(driver.Address, Intel, new Uri(address)));
        await Assert.ThrowsAsync<HttpRequestException>(() => driver.FetchAsync(client));
    }

    private sealed class Fixture(Uri address, byte[] content, Uri? redirect = null)
        : HttpMessageHandler
    {
        private int requests;

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            ++this.requests;
            const int RequestWithOneRedirect = 2;
            Assert.True(this.requests <= (redirect is null ? 1 : RequestWithOneRedirect));
            Assert.Equal(this.requests == 1 ? address : redirect, request.RequestUri);
            if (this.requests == 1 && redirect is not null)
            {
                return Task.FromResult(
                    new HttpResponseMessage(HttpStatusCode.Found)
                    {
                        Headers = { Location = redirect },
                    }
                );
            }
            return Task.FromResult(
                new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(content),
                }
            );
        }
    }
}
