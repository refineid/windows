// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.IO;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

/// <summary>A driver whose exact bytes were approved with this app release.</summary>
internal sealed class DriverDownload
{
    // Current installers are about 1 MiB. Bound the response before buffering it.
    private const int MaximumInstallerBytes = 16 * 1024 * 1024;
    private static readonly HttpClient Client = new()
    {
        MaxResponseContentBufferSize = MaximumInstallerBytes,
        Timeout = TimeSpan.FromSeconds(60),
    };

    private readonly byte[] digest;
    private readonly Uri versionedAddress;

    private DriverDownload(Version version, string platform, byte[] digest)
    {
        this.digest = digest;
        this.Address = new Uri(
            $"https://refineid.github.io/windows/windows-drivers-stable-{platform}.msi"
        );
        this.versionedAddress = new Uri(
            $"https://github.com/refineid/windows/releases/download/v{version}/windows-drivers-stable-{platform}.msi"
        );
    }

    internal Uri Address { get; }

    internal static DriverDownload? ForThisComputer()
    {
        using Stream? input = typeof(DriverDownload).Assembly.GetManifestResourceStream(
            "RefineID.DriverRelease.json"
        );
        if (input is null)
        {
            return null;
        }

        // An emulated x64 process on ARM64 still needs the ARM64 minidriver.
        using JsonDocument release = JsonDocument.Parse(input);
        return Select(RuntimeInformation.OSArchitecture, release.RootElement);
    }

    internal static DriverDownload? Select(Architecture architecture, JsonElement release)
    {
        string? platform = architecture switch
        {
            Architecture.Arm64 => "arm64",
            Architecture.X64 => "x64",
            _ => null,
        };
        if (
            platform is null
            || !Version.TryParse(release.GetProperty("version").GetString(), out Version? version)
            || version.Revision < 0
            || release.GetProperty(platform).GetString() is not string hex
            || hex.Length != SHA256.HashSizeInBytes * 2
            || !hex.All(Uri.IsHexDigit)
        )
        {
            return null;
        }

        return new DriverDownload(version, platform, Convert.FromHexString(hex));
    }

    internal async Task<byte[]> FetchAsync(HttpClient? client = null)
    {
        client ??= Client;
        try
        {
            byte[] current = await client.GetByteArrayAsync(this.Address).ConfigureAwait(false);
            if (SHA256.HashData(current).AsSpan().SequenceEqual(this.digest))
            {
                return current;
            }
        }
        catch (HttpRequestException)
        {
            // Pages may still be deploying. The versioned asset uses the same pin.
        }

        // The stable URL moves when a new release lands. Older app versions
        // accept only the exact installer approved for their release.
        byte[] bytes = await client.GetByteArrayAsync(this.versionedAddress).ConfigureAwait(false);
        if (!SHA256.HashData(bytes).AsSpan().SequenceEqual(this.digest))
        {
            throw new InvalidDataException("Unexpected driver package digest.");
        }

        return bytes;
    }
}
