// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID.Contract.Tests;

using System.Xml;
using System.Xml.Linq;
using Xunit;

/// <summary>
/// The markup rules a XAML compile does not enforce, which UI Automation
/// clients and assistive technology rely on
/// (doc/accessibility-and-ui-automation.md).
/// </summary>
public sealed class XamlTests
{
    private const string AutomationId = "AutomationProperties.AutomationId";

    /// <summary>The controls a holder acts on, by element name.</summary>
    private static readonly string[] ActionableControls =
    [
        "Button",
        "CheckBox",
        "ComboBox",
        "HyperlinkButton",
        "PasswordBox",
        "RadioButton",
        "TextBox",
        "ToggleSwitch",
    ];

    public static TheoryData<string> Pages()
    {
        TheoryData<string> pages = [];
        foreach (string page in Repository.Xaml)
        {
            pages.Add(Path.GetRelativePath(Repository.App, page));
        }
        return pages;
    }

    [Theory]
    [MemberData(nameof(Pages))]
    public void An_automation_id_is_unique_on_its_page(string page)
    {
        Assert.Empty(
            Elements(page)
                .Select(element => element.Attribute(AutomationId)?.Value)
                .OfType<string>()
                .GroupBy(id => id, StringComparer.Ordinal)
                .Where(group => group.Skip(1).Any())
                .Select(group => group.Key)
        );
    }

    [Theory]
    [MemberData(nameof(Pages))]
    public void An_actionable_control_has_an_automation_id(string page)
    {
        Assert.Empty(
            Elements(page)
                .Where(element =>
                    ActionableControls.Contains(element.Name.LocalName)
                    && element.Attribute(AutomationId) is null
                )
                .Select(Describe)
        );
    }

    [Fact]
    public void The_identity_icon_and_name_share_one_action_without_a_separate_travel_button()
    {
        var elements = Elements("MainPage.xaml").ToList();
        var action = Assert.Single(
            elements,
            e => e.Attribute(AutomationId)?.Value == "PersonCardAction"
        );
        Assert.Equal("Button", action.Name.LocalName);
        Assert.Single(action.Descendants(), e => e.Name.LocalName == "FontIcon");
        Assert.Single(action.Descendants(), e => e.Name.LocalName == "TextBlock");
        Assert.DoesNotContain(elements, e => e.Attribute(AutomationId)?.Value == "TravelDocument");
        foreach (var language in Repository.Languages)
        {
            var texts = Repository.Resources(language);
            Assert.NotEmpty(texts["ReadTravelDocument"]);
            Assert.NotEmpty(texts["ScanWithPhone"]);
            Assert.NotEmpty(texts["TravelPhoto"]);
            Assert.NotEmpty(texts["TravelSignature"]);
            Assert.NotEmpty(texts["TravelCopy"]);
            Assert.NotEmpty(texts["TravelSaveAs"]);
        }
    }

    [Fact]
    public void Phone_code_has_one_visible_editor_and_a_polite_status()
    {
        var elements = Elements("PairingDialog.xaml").ToList();
        var input = Assert.Single(elements, element => element.Name.LocalName == "TextBox");
        Assert.Equal("CodeBox", input.Attribute(AutomationId)?.Value);
        Assert.Null(input.Attribute("Opacity"));
        Assert.Null(input.Attribute("MaxLength"));
        Assert.Null(input.Attribute("Visibility"));
        var status = Assert.Single(elements, element => element.Name.LocalName == "TextBlock");
        Assert.Equal("StatusText", status.Attribute(AutomationId)?.Value);
        Assert.Equal("Collapsed", status.Attribute("Visibility")?.Value);
        Assert.Equal("Polite", status.Attribute("AutomationProperties.LiveSetting")?.Value);
        foreach (var language in Repository.Languages)
        {
            var texts = Repository.Resources(language);
            Assert.Equal(texts["CodeBox.Header"], texts["CodeBox.AutomationProperties.Name"]);
            Assert.NotEmpty(texts["PairingInputError"]);
            Assert.NotEmpty(texts["PairingSearching"]);
        }
    }

    private static IEnumerable<XElement> Elements(string page) =>
        XDocument.Load(Path.Combine(Repository.App, page), LoadOptions.SetLineInfo).Descendants();

    private static string Describe(XElement element) =>
        $"{element.Name.LocalName} at line {((IXmlLineInfo)element).LineNumber}";
}
