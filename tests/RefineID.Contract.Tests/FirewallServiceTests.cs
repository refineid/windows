// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID.Contract.Tests;

using Xunit;

public sealed class FirewallServiceTests
{
    [Theory]
    [InlineData("RefineID RAPP", 1, 1, true, true)]
    [InlineData("RefineID RAPP", 1, 1, false, false)]
    [InlineData("RefineID RAPP", 2, 1, true, false)]
    [InlineData("RefineID RAPP", 1, 0, true, false)]
    [InlineData("RefineID RAPP custom", 1, 1, true, false)]
    [InlineData("RefineID", 1, 1, true, false)]
    public void OnlyTheEnabledLegacyInboundAllowRuleIsRetired(
        string name,
        int direction,
        int action,
        bool enabled,
        bool expected
    ) =>
        Assert.Equal(expected, FirewallService.IsLegacyException(name, direction, action, enabled));

    [Fact]
    public void WindowsCanDisableADetachedRuleWithoutRegisteringIt()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        // This COM object stays detached. Never add a test exception to Windows Firewall.
        const int inbound = 1;
        const int allow = 1;
        Type type = Type.GetTypeFromProgID("HNetCfg.FWRule", throwOnError: true)!;
        dynamic rule = Activator.CreateInstance(type)!;
        rule.Name = "RefineID RAPP";
        rule.Direction = inbound;
        rule.Action = allow;
        rule.Enabled = true;
        FirewallService.DisableIfLegacy((FirewallService.IRule)rule);
        Assert.False((bool)rule.Enabled);

        rule.ApplicationName = Environment.ProcessPath!;
        rule.Enabled = true;
        FirewallService.DisableIfLegacy((FirewallService.IRule)rule);
        Assert.True((bool)rule.Enabled);
    }
}
