// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID.Contract.Tests;

using System.Text.RegularExpressions;
using Xunit;

/// <summary>
/// Every language carries the same texts, and the markup and the code name
/// only texts that exist. A missing text shows its key to the holder.
/// </summary>
public sealed partial class ResourceTests
{
    /// <summary>The language every other is compared with.</summary>
    private const string ReferenceLanguage = "en-US";

    [GeneratedRegex(@"x:Uid=""([^""]+)""")]
    private static partial Regex Uid();

    [GeneratedRegex(@"Strings\.(?:Get|Format)\(\s*""([^""]+)""")]
    private static partial Regex CodeKey();

    [GeneratedRegex(@"\{(\d+)[^}]*\}")]
    private static partial Regex Placeholder();

    /// <summary>Keep the number on the same line as the code name.</summary>
    [GeneratedRegex(@"\b(?:PIN|PUK)(?!\u00A0)\s*\d", RegexOptions.IgnoreCase)]
    private static partial Regex InvalidPinSpacing();

    public static TheoryData<string> OtherLanguages()
    {
        TheoryData<string> languages = [];
        foreach (string language in Repository.Languages)
        {
            if (language != ReferenceLanguage)
            {
                languages.Add(language);
            }
        }
        return languages;
    }

    public static TheoryData<string> AllLanguages()
    {
        TheoryData<string> languages = [];
        foreach (string language in Repository.Languages)
        {
            languages.Add(language);
        }
        return languages;
    }

    [Theory]
    [MemberData(nameof(OtherLanguages))]
    public void A_language_has_exactly_the_reference_languages_texts(string language)
    {
        var reference = Repository.Resources(ReferenceLanguage).Keys.ToHashSet();
        var translated = Repository.Resources(language).Keys.ToHashSet();
        Assert.Empty(reference.Except(translated));
        Assert.Empty(translated.Except(reference));
    }

    [Theory]
    [MemberData(nameof(AllLanguages))]
    public void No_text_is_empty(string language)
    {
        Assert.Empty(
            Repository
                .Resources(language)
                .Where(text => string.IsNullOrWhiteSpace(text.Value))
                .Select(text => text.Key)
        );
    }

    [Theory]
    [MemberData(nameof(OtherLanguages))]
    public void A_translation_fills_the_same_placeholders(string language)
    {
        Dictionary<string, string> reference = Repository.Resources(ReferenceLanguage);
        Dictionary<string, string> translated = Repository.Resources(language);
        Assert.Empty(
            reference
                .Where(text =>
                    translated.TryGetValue(text.Key, out string? other)
                    && !Placeholders(text.Value).SetEquals(Placeholders(other))
                )
                .Select(text => text.Key)
        );
    }

    [Theory]
    [MemberData(nameof(AllLanguages))]
    public void Pin_numbers_use_a_nonbreaking_space(string language)
    {
        Assert.Empty(
            Repository
                .Resources(language)
                .Where(text => InvalidPinSpacing().IsMatch(text.Value))
                .Select(text => text.Key)
        );
    }

    [Fact]
    public void Every_uid_in_the_markup_has_a_text()
    {
        var keys = Repository.Resources(ReferenceLanguage).Keys;
        Assert.Empty(
            Repository
                .Captures(Repository.Xaml, Uid())
                .Distinct(StringComparer.Ordinal)
                .Where(uid => !keys.Any(key => key.StartsWith(uid + ".", StringComparison.Ordinal)))
                .ToList()
        );
    }

    [Fact]
    public void Every_key_the_code_names_has_a_text()
    {
        // ResourceLoader addresses a XAML property such as Dialog.Title as Dialog/Title.
        var keys = Repository
            .Resources(ReferenceLanguage)
            .Keys.Select(key => key.Replace('.', '/'))
            .ToHashSet(StringComparer.Ordinal);
        Assert.Empty(
            Repository
                .Captures(Repository.CSharp, CodeKey())
                .Distinct(StringComparer.Ordinal)
                .Where(key => !keys.Contains(key))
                .ToList()
        );
    }

    private static HashSet<string> Placeholders(string text) =>
        Placeholder().Matches(text).Select(match => match.Groups[1].Value).ToHashSet();
}
