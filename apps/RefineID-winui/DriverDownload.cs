// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.IO;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

/// <summary>Downloads an unsigned nightly for the native Windows architecture.</summary>
internal sealed class DriverDownload
{
    private const string BaseUrl = "https://refineid.github.io/windows/";
    private const string Arm64File = "windows-drivers-nightly-arm64.msi";
    private const string X64File = "windows-drivers-nightly-x64.msi";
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
    internal static DriverDownload? ForThisComputer() => Select(RuntimeInformation.OSArchitecture);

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
        using CancellationTokenSource deadline = new(TimeSpan.FromSeconds(60));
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

    internal async Task SaveAsync(string path, ReadOnlyMemory<byte> installer)
    {
        if (
            !Path.IsPathFullyQualified(path)
            || !string.Equals(Path.GetExtension(path), ".msi", StringComparison.OrdinalIgnoreCase)
        )
        {
            throw new InvalidDataException("Expected a local Windows Installer path.");
        }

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
                        $"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl={this.Address.AbsoluteUri}\r\n"
                    )
                    .ConfigureAwait(false);
                await file.WriteAsync(installer).ConfigureAwait(false);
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
        if (response.StatusCode != HttpStatusCode.OK)
        {
            throw new HttpRequestException("Nightly driver download failed.");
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
        const int HexLength = SHA256.HashSizeInBytes * 2;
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
