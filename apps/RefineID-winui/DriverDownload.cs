// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.IO;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

/// <summary>Selects the native driver from the build’s distribution channel.</summary>
internal sealed class DriverDownload
{
    private const string BaseUrl = "https://refineid.github.io/windows/";
    private const string Arm64File = "windows-drivers-nightly-arm64.msi";
    private const string X64File = "windows-drivers-nightly-x64.msi";
    private const int ApprovalFieldCount = 3; // version, arm64, x64
    private const int HexDigitsPerByte = 2; // RFC 4648 section 8
    private const int HexLength = SHA256.HashSizeInBytes * HexDigitsPerByte;
    private static readonly TimeSpan DownloadTimeout = TimeSpan.FromMinutes(1);

    // Windows URLZONE_INTERNET, urlmon.h.
    private const int InternetZone = 3;

    private const int MaximumChecksumBytes = 256;
    private const int MaximumInstallerBytes = 16 * 1024 * 1024;
    private static readonly Uri Checksums = new(BaseUrl + "SHA256SUMS");
    private static readonly HttpClient Client = new(
        new HttpClientHandler
        {
            AllowAutoRedirect = false,
            CheckCertificateRevocationList = true,
            UseCookies = false,
        }
    );

    private readonly string fileName;
    private readonly string? approvedDigest;
    internal bool IsSignedRelease => this.approvedDigest is not null;

    // doc/installer-upgrade.md: canonical UTC YY.M.D.HHMM with decimal
    // components and no zero padding. Only accept two-digit release years.
    private sealed class ReleaseStamp
    {
        private readonly string canonical;

        private ReleaseStamp(string canonical) => this.canonical = canonical;

        public override string ToString() => this.canonical;

        internal static ReleaseStamp? Parse(string text)
        {
            if (
                !Version.TryParse(text, out Version? version)
                || version.ToString() != text
                || version.Revision < 0
            )
            {
                return null;
            }

            // The final two decimal positions are minutes, not elapsed
            // minutes since midnight. Reject 24:00 instead of rolling dates.
            const int MinuteRadix = 100;
            var (hour, minute) = Math.DivRem(version.Revision, MinuteRadix);
            if (hour > TimeOnly.MaxValue.Hour || minute > TimeOnly.MaxValue.Minute)
            {
                return null;
            }
            string date = FormattableString.Invariant(
                $"20{version.Major}.{version.Minor}.{version.Build}"
            );
            return DateOnly.TryParseExact(
                date,
                "yyyy.M.d",
                System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.None,
                out _
            )
                ? new ReleaseStamp(text)
                : null;
        }
    }

    private DriverDownload(ReleaseStamp version, string platform, string digest)
    {
        this.approvedDigest = digest;
        this.fileName = $"windows-drivers-stable-{platform}.msi";
        this.Address = new Uri(
            $"https://github.com/refineid/windows/releases/download/v{version}/{this.fileName}"
        );
    }

    private DriverDownload(string fileName)
    {
        this.fileName = fileName;
        this.Address = new Uri(BaseUrl + fileName);
    }

    internal Uri Address { get; }

    internal string SuggestedFileName =>
        Path.GetFileNameWithoutExtension(this.fileName)
            .Replace("nightly-", "nightly-unsigned-", StringComparison.Ordinal);

    // An emulated x64 process on Windows on Arm needs the ARM64 minidriver.
    internal static DriverDownload? ForThisComputer()
    {
#if REFINEID_STORE
        using Stream? input = typeof(DriverDownload).Assembly.GetManifestResourceStream(
            "RefineID.DriverRelease.json"
        );
        return input is null ? null : Approved(RuntimeInformation.OSArchitecture, input);
#else
        return Select(RuntimeInformation.OSArchitecture);
#endif
    }

    // Only the embedded approval can identify a stable release. A missing
    // or invalid record disables the action without consulting Pages.
    internal static DriverDownload? Approved(Architecture os, Stream input)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(input);
            JsonElement record = document.RootElement;
            if (
                record.ValueKind != JsonValueKind.Object
                || record.EnumerateObject().Count() != ApprovalFieldCount
                || Field(record, "version") is not string text
                || ReleaseStamp.Parse(text) is not ReleaseStamp version
                || Field(record, "arm64") is not string arm
                || !IsDigest(arm)
                || Field(record, "x64") is not string intel
                || !IsDigest(intel)
                || string.Equals(arm, intel, StringComparison.OrdinalIgnoreCase)
            )
            {
                return null;
            }
            return os switch
            {
                Architecture.Arm64 => new DriverDownload(version, "arm64", arm),
                Architecture.X64 => new DriverDownload(version, "x64", intel),
                _ => null,
            };
        }
        catch (JsonException)
        {
            return null;
        }

        static string? Field(JsonElement record, string key) =>
            record.TryGetProperty(key, out JsonElement field)
            && field.ValueKind == JsonValueKind.String
                ? field.GetString()
                : null;
        static bool IsDigest(string hex) =>
            hex.Length == HexLength && hex.All(char.IsAsciiHexDigit);
    }

    internal static DriverDownload? Select(Architecture os) =>
        os switch
        {
            Architecture.Arm64 => new DriverDownload(Arm64File),
            Architecture.X64 => new DriverDownload(X64File),
            _ => null,
        };

    internal async Task<byte[]> FetchAsync(HttpClient? client = null)
    {
        client ??= Client;
        using CancellationTokenSource deadline = new(DownloadTimeout);
        if (this.IsSignedRelease)
        {
            byte[] package = await this.FetchReleaseAsync(client, deadline.Token)
                .ConfigureAwait(false);
            this.VerifyRelease(package);
            return package;
        }
        byte[] sums = await GetAsync(client, Checksums, MaximumChecksumBytes, deadline.Token)
            .ConfigureAwait(false);
        string expected = this.SelectChecksum(sums);
        byte[] installer = await GetAsync(
                client,
                this.Address,
                MaximumInstallerBytes,
                deadline.Token
            )
            .ConfigureAwait(false);
        if (
            !string.Equals(
                Convert.ToHexStringLower(SHA256.HashData(installer)),
                expected,
                StringComparison.Ordinal
            )
        )
        {
            throw new InvalidDataException("Nightly driver checksum mismatch.");
        }

        return installer;
    }

    // The shared HTTP handler disables automatic redirects. Follow only
    // GitHub's HTTPS release-asset redirect, with the original deadline.
    private async Task<byte[]> FetchReleaseAsync(HttpClient client, CancellationToken token)
    {
        using HttpResponseMessage response = await client
            .GetAsync(this.Address, HttpCompletionOption.ResponseHeadersRead, token)
            .ConfigureAwait(false);
        if (
            response.StatusCode == HttpStatusCode.Found
            && response.Headers.Location is { IsAbsoluteUri: true, IsDefaultPort: true } target
            && target.Scheme == Uri.UriSchemeHttps
            && target.UserInfo.Length == 0
            && target.Host == "release-assets.githubusercontent.com"
        )
        {
            return await GetAsync(client, target, MaximumInstallerBytes, token)
                .ConfigureAwait(false);
        }
        return await ReadAsync(response, MaximumInstallerBytes, token).ConfigureAwait(false);
    }

    private void VerifyRelease(ReadOnlySpan<byte> package)
    {
        if (
            this.approvedDigest is string expected
            && !string.Equals(
                Convert.ToHexString(SHA256.HashData(package)),
                expected,
                StringComparison.OrdinalIgnoreCase
            )
        )
        {
            throw new InvalidDataException("Unapproved driver package.");
        }
    }

    private static bool IsLocalDestination(string path)
    {
        if (!Path.IsPathFullyQualified(path))
        {
            return false;
        }
        if (!OperatingSystem.IsWindows())
        {
            return !path.StartsWith("//", StringComparison.Ordinal);
        }
        // An extended drive path is local only if the underlying drive is.
        const string ExtendedPrefix = @"\\?\";
        string drivePath = path.StartsWith(ExtendedPrefix, StringComparison.Ordinal)
            ? path[ExtendedPrefix.Length..]
            : path;
        string? drive = Path.GetPathRoot(drivePath);
        if (
            string.IsNullOrEmpty(drive)
            || !char.IsAsciiLetter(drive[0])
            || !Path.IsPathFullyQualified(drivePath)
            || new DriveInfo(drive).DriveType == DriveType.Network
        )
        {
            return false;
        }

        // Check from the root down so a link is rejected before resolving
        // any directory below it.
        var parents = new Stack<DirectoryInfo>();
        for (var dir = new FileInfo(path).Directory; dir is not null; dir = dir.Parent)
        {
            parents.Push(dir);
        }
        return parents.All(dir => (dir.Attributes & FileAttributes.ReparsePoint) == 0);
    }

    internal async Task SaveAsync(string path, ReadOnlyMemory<byte> installer)
    {
        if (
            !IsLocalDestination(path)
            || !string.Equals(Path.GetExtension(path), ".msi", StringComparison.OrdinalIgnoreCase)
        )
        {
            throw new InvalidDataException("Expected a local Windows Installer path.");
        }

        // The caller can still mutate a ReadOnlyMemory backing array.
        byte[] snapshot = installer.ToArray();
        this.VerifyRelease(snapshot);
        // Keep the previous installer intact until the complete replacement,
        // including its Internet zone marker, is ready on the same volume.
        string temporary = Path.Combine(Path.GetDirectoryName(path)!, Path.GetRandomFileName());
        FileStream file = File.Open(
            temporary,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None
        );
        try
        {
            using (file)
            {
                await File.WriteAllTextAsync(
                        temporary + ":Zone.Identifier",
                        $"[ZoneTransfer]\r\nZoneId={InternetZone}\r\nHostUrl={this.Address.AbsoluteUri}\r\n"
                    )
                    .ConfigureAwait(false);
                await file.WriteAsync(snapshot).ConfigureAwait(false);
            }

            File.Move(temporary, path, overwrite: true);
        }
        catch
        {
            File.Delete(temporary);
            throw;
        }
    }

    private static async Task<byte[]> GetAsync(
        HttpClient client,
        Uri address,
        int limit,
        CancellationToken cancellationToken
    )
    {
        using HttpResponseMessage response = await client
            .GetAsync(address, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        return await ReadAsync(response, limit, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<byte[]> ReadAsync(
        HttpResponseMessage response,
        int limit,
        CancellationToken cancellationToken
    )
    {
        if (response.StatusCode != HttpStatusCode.OK)
        {
            throw new HttpRequestException("Driver download failed.");
        }

        await response.Content.LoadIntoBufferAsync(limit, cancellationToken).ConfigureAwait(false);
        byte[] data = await response
            .Content.ReadAsByteArrayAsync(cancellationToken)
            .ConfigureAwait(false);
        if (data.Length == 0 || data.Length > limit)
        {
            throw new InvalidDataException("Unexpected download size.");
        }

        return data;
    }

    // The same-origin checksums detect incomplete downloads and nightly rotations.
    // They do not authenticate the publisher of an unsigned build.
    private string SelectChecksum(byte[] sums)
    {
        string[] lines = Encoding
            .ASCII.GetString(sums)
            .Replace("\r\n", "\n", StringComparison.Ordinal)
            .Split('\n');
        if (lines is not [string first, string second, ""])
        {
            throw new InvalidDataException("Expected exactly two nightly driver checksums.");
        }

        if (first.EndsWith(X64File, StringComparison.Ordinal))
        {
            (first, second) = (second, first);
        }

        string arm64 = ParseChecksum(first, Arm64File);
        string x64 = ParseChecksum(second, X64File);
        if (string.Equals(arm64, x64, StringComparison.Ordinal))
        {
            throw new InvalidDataException("Both driver architectures have the same checksum.");
        }

        return this.fileName == Arm64File ? arm64 : x64;
    }

    private static string ParseChecksum(string line, string fileName)
    {
        string suffix = "  " + fileName;
        if (
            line.Length != HexLength + suffix.Length
            || !line.EndsWith(suffix, StringComparison.Ordinal)
            || !line[..HexLength].All(char.IsAsciiHexDigitLower)
        )
        {
            throw new InvalidDataException("Invalid nightly driver checksum.");
        }

        return line[..HexLength];
    }
}
