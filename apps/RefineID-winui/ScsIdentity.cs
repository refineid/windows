// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

/// <summary>A per-user CNG server key owns its exact public certificate pair.
/// The temporary CA key never leaves Core. Only an explicit enable may add trust.</summary>
internal static class ScsIdentity
{
    private const string KeyName = "RefineID.SCS.Localhost";
    private const string Root = "RefineID.SCS.Root";
    private const string Leaf = "RefineID.SCS.Leaf";
    private const CngPropertyOptions Persistent =
        CngPropertyOptions.CustomProperty | CngPropertyOptions.Persist;

    internal static bool Configured => CngKey.Exists(KeyName);

    internal static CngKey CreateKey(string name, out X509Certificate2 issuer)
    {
        var key = CngKey.Create(
            CngAlgorithm.ECDsaP256,
            name,
            new CngKeyCreationParameters
            {
                ExportPolicy = CngExportPolicies.None,
                KeyUsage = CngKeyUsages.Signing,
            }
        );
        try
        {
            using var signer = new ECDsaCng(key);
            var (leaf, root) = ScsNative.Issue(signer.ExportSubjectPublicKeyInfo());
            key.SetProperty(new CngProperty(Leaf, leaf, Persistent));
            key.SetProperty(new CngProperty(Root, root, Persistent));
            issuer = X509CertificateLoader.LoadCertificate(root);
            return key;
        }
        catch
        {
            key.Delete();
            key.Dispose();
            throw;
        }
    }

    [SuppressMessage(
        "Security",
        "CA5380",
        Justification = "Explicit opt-in for this user only. Core issues a dedicated localhost chain, destroys the issuer key and the switch removes that exact issuer."
    )]
    internal static X509Certificate2 Enable()
    {
        using var key = CreateKey(KeyName, out var issuer);
        try
        {
            using var authority = issuer;
            using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
            store.Add(authority);
            return ServerCertificate(key);
        }
        catch
        {
            Remove(key);
            throw;
        }
    }

    private static X509Certificate2 Read(CngKey key, string property) =>
        X509CertificateLoader.LoadCertificate(
            key.GetProperty(property, CngPropertyOptions.CustomProperty).GetValue()
                ?? throw new CryptographicException()
        );

    internal static X509Certificate2 Authority(CngKey key) => Read(key, Root);

    internal static X509Certificate2 ServerCertificate(CngKey key)
    {
        using var signer = new ECDsaCng(key);
        using var certificate = Read(key, Leaf);
        var now = DateTime.UtcNow;
        if (
            now < certificate.NotBefore.ToUniversalTime()
            || now >= certificate.NotAfter.ToUniversalTime()
        )
        {
            throw new CryptographicException();
        }
        return certificate.CopyWithPrivateKey(signer);
    }

    internal static X509Certificate2 Restore()
    {
        using var key = CngKey.Open(KeyName);
        using var authority = Authority(key);
        using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        if (!store.Certificates.Contains(authority))
        {
            throw new CryptographicException();
        }
        return ServerCertificate(key);
    }

    internal static void Disable()
    {
        using var lease = ScsHost.ClaimIdentity();
        if (Configured)
        {
            using var key = CngKey.Open(KeyName);
            Remove(key);
        }
    }

    private static void Remove(CngKey key)
    {
        if (key.HasProperty(Root, CngPropertyOptions.CustomProperty))
        {
            using var authority = Authority(key);
            if (
                !string.Equals(
                    authority.GetNameInfo(X509NameType.SimpleName, false),
                    "RefineID SCS Localhost Root CA",
                    StringComparison.Ordinal
                )
            )
            {
                throw new CryptographicException();
            }
            using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
            if (store.Certificates.Contains(authority))
            {
                store.Remove(authority);
            }
        }
        key.Delete();
    }
}
