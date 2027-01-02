// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Runtime.InteropServices;

/// <summary>Retires the old inbound RAPP exception under the caller's existing permissions.</summary>
internal static class FirewallService
{
    private const string RuleName = "RefineID RAPP";
    private const int Inbound = 1; // NET_FW_RULE_DIR_IN
    private const int Allow = 1; // NET_FW_ACTION_ALLOW

    // netfw.idl. Bind by dispatch ID rather than relying on a partial vtable.
    private const int PolicyRules = 7;
    private const int RulesItem = 4;
    private const int RuleNameId = 1;
    private const int RuleApplication = 3;
    private const int RuleService = 4;
    private const int RuleDirection = 11;
    private const int RuleEnabled = 14;
    private const int RuleAction = 18;

    [ComImport, Guid("E2B3C97F-6AE1-41AC-817A-F6F92166D7DD")]
    private class FirewallPolicy { }

    [ComImport, Guid("98325047-C671-4174-8D81-DEFCD3F03186")]
    [InterfaceType(ComInterfaceType.InterfaceIsIDispatch)]
    private interface IPolicy
    {
        [DispId(PolicyRules)]
        IRules Rules { get; }
    }

    [ComImport, Guid("9C4C6277-5027-441E-AFAE-CA1F542DA009")]
    [InterfaceType(ComInterfaceType.InterfaceIsIDispatch)]
    private interface IRules
    {
        [DispId(RulesItem)]
        IRule Item(string name);
    }

    [ComImport, Guid("AF230D27-BABA-4E42-ACED-F524F22CFCE2")]
    [InterfaceType(ComInterfaceType.InterfaceIsIDispatch)]
    internal interface IRule
    {
        [DispId(RuleNameId)]
        string Name { get; }

        [DispId(RuleApplication)]
        string? ApplicationName { get; }

        [DispId(RuleService)]
        string? ServiceName { get; }

        [DispId(RuleDirection)]
        int Direction { get; }

        [DispId(RuleAction)]
        int Action { get; }

        [DispId(RuleEnabled)]
        bool Enabled { get; set; }
    }

    internal static bool IsLegacyException(string name, int direction, int action, bool enabled) =>
        enabled
        && direction == Inbound
        && action == Allow
        && string.Equals(name, RuleName, StringComparison.Ordinal);

    internal static void DisableIfLegacy(IRule rule)
    {
        if (
            IsLegacyException(rule.Name, rule.Direction, rule.Action, rule.Enabled)
            && string.IsNullOrEmpty(rule.ApplicationName)
            && string.IsNullOrEmpty(rule.ServiceName)
        )
        {
            rule.Enabled = false;
        }
    }

    public static void DisableLegacyRule()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            var policy = (IPolicy)new FirewallPolicy();
            DisableIfLegacy(policy.Rules.Item(RuleName));
        }
        catch (FileNotFoundException)
        {
            // Normal on a clean installation.
        }
    }
}
