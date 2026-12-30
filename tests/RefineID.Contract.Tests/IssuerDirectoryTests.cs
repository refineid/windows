// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID.Contract.Tests;

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;

public sealed class IssuerDirectoryTests
{
    private const string Catalog = "https://dvv.fineid.fi/api/v1/cas";

    [Fact]
    public async Task OnlyPublicAuthoritiesArePublishedAndFailurePreservesTheLastBatch()
    {
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            var path = Path.Combine(folder.FullName, "issuers");
            using var ca = Certificate(true);
            using var leaf = Certificate(false);
            using var fixture = new Fixture(ca);
            using var client = new HttpClient(fixture);
            await IssuerDirectory.UpdateAsync(client, path, CancellationToken.None);
            await IssuerDirectory.UpdateAsync(client, path, CancellationToken.None);
            const int CatalogAndCertificateRequests = 2;
            Assert.Equal(CatalogAndCertificateRequests, fixture.Requests);
            var expected = Convert.ToBase64String(ca.RawData);
            Assert.Equal(expected, Assert.Single(File.ReadAllLines(path)));

            File.SetLastWriteTimeUtc(path, DateTime.UnixEpoch);
            using var failed = new HttpClient(new Fixture(leaf));
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                IssuerDirectory.UpdateAsync(failed, path, CancellationToken.None)
            );
            Assert.Equal(expected, Assert.Single(File.ReadAllLines(path)));
            Assert.Single(folder.GetFiles());
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    private static X509Certificate2 Certificate(bool isCa)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Fixture", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(isCa, false, 0, true));
        var now = DateTimeOffset.UtcNow;
        return request.CreateSelfSigned(now, now.AddDays(1));
    }

    private sealed class Fixture(X509Certificate2 certificate) : HttpMessageHandler
    {
        internal int Requests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            bool catalog = ++this.Requests == 1;
            Assert.Equal(
                new Uri(catalog ? Catalog : Catalog + "/17/certificate"),
                request.RequestUri
            );
            const string response = """
                [{"symbolic":true,"category":"organization","name":"DVV Fixture",
                  "children":[{"id":17,"uriCA":"https://ignored.invalid/"},{"id":17}]},
                 {"symbolic":true,"category":"serviceprovider","name":"DVV Other","children":[{"id":18}]}]
                """;
            return Task.FromResult(
                new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = catalog
                        ? new StringContent(response)
                        : new ByteArrayContent(certificate.RawData),
                }
            );
        }
    }
}
