// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32;

/// <summary>A per-user CNG server key owns its exact public certificate pair.
/// The temporary CA key never leaves Core. Only an explicit enable may add trust.</summary>
internal static class ScsIdentity
{
    private const string KeyName = "RefineID.SCS.Localhost";
    private const string Root = "RefineID.SCS.Root";
    private const string Leaf = "RefineID.SCS.Leaf";
    private const CngPropertyOptions Persistent =
        CngPropertyOptions.CustomProperty | CngPropertyOptions.Persist;

    // A failed trust removal can leave a key. Its existence never authorizes a restart.
    private const string Settings = @"HKEY_CURRENT_USER\Software\RefineID";
    internal static bool Configured
    {
        get => Registry.GetValue(Settings, "ScsEnabled", null) is 1;
        private set =>
            Registry.SetValue(Settings, "ScsEnabled", value ? 1 : 0, RegistryValueKind.DWord);
    }

    private const string IssuerId = "ScsIssuerSha256";
    private static string? IssuerFingerprint =>
        Registry.GetValue(Settings, IssuerId, null) as string;
    internal static bool HasIdentity => IssuerFingerprint is not null || CngKey.Exists(KeyName);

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
        if (Configured)
        {
            throw new InvalidOperationException();
        }
        if (HasIdentity)
        {
            Disable();
        }
        using var key = CreateKey(KeyName, out var issuer);
        try
        {
            using var authority = issuer;
            using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
            Registry.SetValue(
                Settings,
                IssuerId,
                authority.GetCertHashString(HashAlgorithmName.SHA256)
            );
            store.Add(authority);
            var certificate = ServerCertificate(key, authority);
            try
            {
                Configured = true;
                return certificate;
            }
            catch
            {
                certificate.Dispose();
                throw;
            }
        }
        catch
        {
            Disable();
            throw;
        }
    }

    private static X509Certificate2 Read(CngKey key, string property) =>
        X509CertificateLoader.LoadCertificate(
            key.GetProperty(property, CngPropertyOptions.CustomProperty).GetValue()
                ?? throw new CryptographicException()
        );

    internal static X509Certificate2 Authority(CngKey key) => Read(key, Root);

    internal static string? RemovalFingerprint(CngKey? key, string? saved)
    {
        if (key is null || !key.HasProperty(Root, CngPropertyOptions.CustomProperty))
        {
            return saved;
        }
        using var authority = Authority(key);
        string fingerprint = authority.GetCertHashString(HashAlgorithmName.SHA256);
        if (saved is not null && saved != fingerprint)
        {
            throw new CryptographicException();
        }
        return fingerprint;
    }

    internal static X509Certificate2 ServerCertificate(CngKey key, X509Certificate2 authority)
    {
        using var signer = new ECDsaCng(key);
        using var certificate = Read(key, Leaf);
        var now = DateTime.UtcNow;
        if (
            authority.NotBefore.ToUniversalTime() != certificate.NotBefore.ToUniversalTime()
            || authority.NotAfter.ToUniversalTime() != certificate.NotAfter.ToUniversalTime()
            || now < certificate.NotBefore.ToUniversalTime()
            || now >= certificate.NotAfter.ToUniversalTime()
        )
        {
            throw new CryptographicException();
        }
        return certificate.CopyWithPrivateKey(signer);
    }

    internal static X509Certificate2 Restore()
    {
        if (!Configured)
        {
            throw new CryptographicException();
        }
        using var key = CngKey.Open(KeyName);
        using var authority = Authority(key);
        using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        if (
            authority.GetCertHashString(HashAlgorithmName.SHA256) != IssuerFingerprint
            || !store.Certificates.Contains(authority)
        )
        {
            throw new CryptographicException();
        }
        return ServerCertificate(key, authority);
    }

    internal static void Disable()
    {
        Configured = false;
        using var key = CngKey.Exists(KeyName) ? CngKey.Open(KeyName) : null;
        if (RemovalFingerprint(key, IssuerFingerprint) is string fingerprint)
        {
            using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
            foreach (
                var authority in store.Certificates.FindByThumbprint(
                    HashAlgorithmName.SHA256,
                    fingerprint
                )
            )
            {
                using (authority)
                {
                    if (
                        authority.GetNameInfo(X509NameType.SimpleName, false)
                        != "RefineID SCS Localhost Root CA"
                    )
                    {
                        throw new CryptographicException();
                    }
                    store.Remove(authority);
                    if (store.Certificates.Contains(authority))
                    {
                        throw new CryptographicException();
                    }
                }
            }
            using var settings = Registry.CurrentUser.OpenSubKey(
                @"Software\RefineID",
                writable: true
            );
            settings?.DeleteValue(IssuerId, throwOnMissingValue: false);
        }
        key?.Delete();
    }
}
