// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Globalization;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

/// <summary>Public path candidates only. Never fetch a URL from a card.</summary>
internal static class IssuerDirectory
{
    private static readonly Uri Catalog = new("https://dvv.fineid.fi/api/v1/cas");
    private static readonly TimeSpan FetchTimeout = TimeSpan.FromSeconds(45);

    private static readonly TimeSpan RefreshInterval = TimeSpan.FromDays(7);
    private const int MaximumAuthorities = 32;
    private const int MaximumCatalogBytes = 256 * 1024;
    private const int MaximumCertificateBytes = 16 * 1024;

    internal static async Task RefreshAsync()
    {
        try
        {
            var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!Path.IsPathFullyQualified(local))
            {
                return;
            }

            var path = Path.Combine(local, "RefineID", "dvv-cas.base64");
            using var handler = new HttpClientHandler
            {
                AllowAutoRedirect = false,
                CheckCertificateRevocationList = true,
                UseCookies = false,
            };
            using var client = new HttpClient(handler, disposeHandler: false)
            {
                MaxResponseContentBufferSize = MaximumCatalogBytes,
            };
            using var deadline = new CancellationTokenSource(FetchTimeout);
            await UpdateAsync(client, path, deadline.Token).ConfigureAwait(false);
        }
        catch (Exception error)
            when (error
                    is IOException
                        or InvalidDataException
                        or UnauthorizedAccessException
                        or HttpRequestException
                        or OperationCanceledException
                        or CryptographicException
                        or JsonException
                        or InvalidOperationException
                        or KeyNotFoundException
                        or FormatException
            )
        {
            // The previous snapshot remains usable offline. Core checks validity at use.
        }
    }

    internal static async Task UpdateAsync(HttpClient client, string path, CancellationToken token)
    {
        var age = DateTime.UtcNow - File.GetLastWriteTimeUtc(path);
        if (age >= TimeSpan.Zero && age < RefreshInterval && File.Exists(path))
        {
            return;
        }

        var bytes = await client.GetByteArrayAsync(Catalog, token).ConfigureAwait(false);
        using var catalog = JsonDocument.Parse(bytes);
        var ids = new HashSet<int>();
        foreach (var group in catalog.RootElement.EnumerateArray())
        {
            if (
                !group.TryGetProperty("symbolic", out var symbolic)
                || symbolic.ValueKind != JsonValueKind.True
                || group.GetProperty("category").GetString()
                    is not ("citizen" or "organization" or "root")
                || group
                    .GetProperty("name")
                    .GetString()
                    ?.StartsWith("DVV ", StringComparison.Ordinal) != true
            )
            {
                continue;
            }

            foreach (var child in group.GetProperty("children").EnumerateArray())
            {
                int id = child.GetProperty("id").GetInt32();
                ids.Add(id);
                if (id <= 0 || ids.Count > MaximumAuthorities)
                {
                    throw new InvalidDataException();
                }
            }
        }

        if (ids.Count == 0)
        {
            throw new InvalidDataException();
        }

        var candidates = new HashSet<string>(StringComparer.Ordinal);
        foreach (int id in ids)
        {
            var uri = new Uri(
                Catalog.AbsoluteUri
                    + "/"
                    + id.ToString(CultureInfo.InvariantCulture)
                    + "/certificate"
            );
            var der = await client.GetByteArrayAsync(uri, token).ConfigureAwait(false);
            if (der.Length > MaximumCertificateBytes)
            {
                throw new InvalidDataException();
            }

            using var certificate = X509CertificateLoader.LoadCertificate(der);
            if (
                certificate.Extensions.OfType<X509BasicConstraintsExtension>().SingleOrDefault()
                is not { CertificateAuthority: true }
            )
            {
                throw new InvalidDataException();
            }

            candidates.Add(Convert.ToBase64String(certificate.RawData));
        }

        var folder = Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var pending = Path.Combine(folder.FullName, Path.GetRandomFileName());
        try
        {
            await File.WriteAllLinesAsync(pending, candidates, token).ConfigureAwait(false);
            File.Move(pending, path, overwrite: true);
        }
        finally
        {
            File.Delete(pending);
        }
    }
}
