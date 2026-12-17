// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Globalization;
using Microsoft.Windows.ApplicationModel.Resources;

/// <summary>
/// The texts the code shows to the user, read from
/// Strings/&lt;language&gt;/Resources.resw for the Windows display language;
/// a language without a text falls back to English. The texts the XAML
/// shows come from the same files through x:Uid.
/// </summary>
internal static class Strings
{
    private static readonly ResourceLoader Loader = new();

    /// <summary>
    /// The text under <paramref name="key"/>; the key itself when no
    /// language has it, so a missing entry shows rather than hides.
    /// </summary>
    public static string Get(string key)
    {
        string text = Loader.GetString(key);
        return string.IsNullOrEmpty(text) ? key : text;
    }

    /// <summary>
    /// The text under <paramref name="key"/> with its numbered placeholders
    /// filled in the user's culture.
    /// </summary>
    public static string Format(string key, params object[] arguments) =>
        string.Format(CultureInfo.CurrentCulture, Get(key), arguments);
}
