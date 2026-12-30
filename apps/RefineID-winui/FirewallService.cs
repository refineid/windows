// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.ComponentModel;
using System.Diagnostics;
using System.IO;

/// <summary>
/// Finds and disables, without elevation, the inbound Windows Firewall rule earlier
/// releases opened for RAPP.
/// </summary>
internal static class FirewallService
{
    private const string RuleName = "RefineID RAPP";

    /// <summary>
    /// Resolves netsh.exe to its canonical system path in the Windows system directory.
    /// Returns null if the system directory is unavailable or unresolvable.
    /// </summary>
    private static string? GetNetshPath()
    {
        string systemDir = Environment.SystemDirectory;
        if (string.IsNullOrEmpty(systemDir))
        {
            return null;
        }

        string candidate = Path.Combine(systemDir, "netsh.exe");
        return Path.IsPathFullyQualified(candidate) ? candidate : null;
    }

    private static readonly TimeSpan CommandTimeout = TimeSpan.FromSeconds(3);

    private static string? RunNetsh(string arguments, CancellationToken deadline)
    {
        string? path = GetNetshPath();
        if (path is null)
        {
            return null;
        }
        try
        {
            using var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = path,
                    Arguments = arguments,
                    WorkingDirectory = Environment.SystemDirectory,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                },
            };
            if (deadline.IsCancellationRequested)
            {
                return null;
            }
            process.Start();
            // Drain both streams concurrently. Neither EOF nor exit is
            // guaranteed if the other redirected pipe fills.
            var output = process.StandardOutput.ReadToEndAsync(deadline);
            var errors = process.StandardError.ReadToEndAsync(deadline);
            try
            {
                Task.WhenAll(output, errors, process.WaitForExitAsync(deadline))
                    .WaitAsync(deadline)
                    .GetAwaiter()
                    .GetResult();
            }
            catch (OperationCanceledException)
            {
                if (!process.HasExited)
                {
                    process.Kill();
                }
                return null;
            }

            return process.ExitCode == 0 ? output.GetAwaiter().GetResult() : null;
        }
        catch (Exception error)
            when (error is Win32Exception or InvalidOperationException or IOException)
        {
            return null;
        }
    }

    /// <summary>Disables the enabled legacy rule without elevation.</summary>
    public static bool DisableLegacyRule()
    {
        using var deadline = new CancellationTokenSource(CommandTimeout);
        string? output = RunNetsh(
            $"advfirewall firewall show rule name=\"{RuleName}\"",
            deadline.Token
        );
        if (output is null)
        {
            return false;
        }
        bool enabled =
            output.Contains(RuleName, StringComparison.OrdinalIgnoreCase)
            && (
                output.Contains("Yes", StringComparison.OrdinalIgnoreCase)
                || output.Contains("Kyllä", StringComparison.OrdinalIgnoreCase)
                || output.Contains("Ja", StringComparison.OrdinalIgnoreCase)
                || output.Contains("Oui", StringComparison.OrdinalIgnoreCase)
            );
        return !enabled
            || RunNetsh(
                $"advfirewall firewall set rule name=\"{RuleName}\" new enable=no",
                deadline.Token
            )
                is not null;
    }
}
