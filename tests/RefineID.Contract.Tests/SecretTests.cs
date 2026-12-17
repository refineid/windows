// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID.Contract.Tests;

using System.Text.RegularExpressions;
using Xunit;

/// <summary>
/// No program reads a PIN, a PUK or a CAN from its environment, which other
/// programs of the user can read (AGENTS.md).
/// </summary>
public sealed partial class SecretTests
{
    [GeneratedRegex(
        @"(?:env::var(?:_os)?|GetEnvironmentVariable)\(\s*""([^""]*(?:PIN|PUK|CAN)[^""]*)""",
        RegexOptions.IgnoreCase
    )]
    private static partial Regex SecretVariable();

    [Fact]
    public void No_secret_is_read_from_the_environment()
    {
        var sources = Directory
            .EnumerateFiles(Repository.Crates, "*.rs", SearchOption.AllDirectories)
            .Concat(Repository.CSharp);

        Assert.Empty(Repository.Captures(sources, SecretVariable()).ToList());
    }
}
