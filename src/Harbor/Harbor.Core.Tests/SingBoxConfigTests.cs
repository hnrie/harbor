/*
 * Copyright (c) 2026 Harbor
 *
 * This file is part of Harbor, a GPL-3.0 derivative of ProtonVPN.
 *
 * Harbor is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Harbor is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 */

using System.Text.Json;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Harbor.Core.Tests;

[TestClass]
public sealed class SingBoxConfigTests
{
    private const string ProxyExe = @"C:\Program Files\Harbor\engine\python\python.exe";

    [TestMethod]
    public void Build_RoutesEveryConnectionThroughTheLocalProxy()
    {
        using JsonDocument document = JsonDocument.Parse(SingBoxConfig.Build(8899, ProxyExe));
        JsonElement root = document.RootElement;

        JsonElement http = root.GetProperty("outbounds")[0];
        Assert.AreEqual("http", http.GetProperty("type").GetString());
        Assert.AreEqual("urban", http.GetProperty("tag").GetString());
        Assert.AreEqual("127.0.0.1", http.GetProperty("server").GetString());
        Assert.AreEqual(8899, http.GetProperty("server_port").GetInt32());

        Assert.AreEqual("urban", root.GetProperty("route").GetProperty("final").GetString());
    }

    [TestMethod]
    public void Build_CreatesAnAutoRoutedTunnelAdapter()
    {
        using JsonDocument document = JsonDocument.Parse(SingBoxConfig.Build(8899, ProxyExe));
        JsonElement tun = document.RootElement.GetProperty("inbounds")[0];

        Assert.AreEqual("tun", tun.GetProperty("type").GetString());
        Assert.AreEqual("Harbor", tun.GetProperty("interface_name").GetString());
        Assert.IsTrue(tun.GetProperty("auto_route").GetBoolean());
        Assert.IsTrue(tun.GetProperty("strict_route").GetBoolean());
        Assert.AreEqual("gvisor", tun.GetProperty("stack").GetString());
    }

    [TestMethod]
    public void Build_AnswersDnsInsideTheTunnel()
    {
        using JsonDocument document = JsonDocument.Parse(SingBoxConfig.Build(8899, ProxyExe));
        JsonElement dns = document.RootElement.GetProperty("dns");
        JsonElement server = dns.GetProperty("servers")[0];

        Assert.AreEqual("https", server.GetProperty("type").GetString());
        Assert.AreEqual("urban", server.GetProperty("detour").GetString());
        Assert.AreEqual("remote", dns.GetProperty("final").GetString());
        Assert.AreEqual("ipv4_only", dns.GetProperty("strategy").GetString());
    }

    [TestMethod]
    public void Build_HijacksDnsBeforeRejectingUdp()
    {
        using JsonDocument document = JsonDocument.Parse(SingBoxConfig.Build(8899, ProxyExe));
        JsonElement rules = document.RootElement.GetProperty("route").GetProperty("rules");

        int hijack = -1;
        int rejectUdp = -1;

        for (int index = 0; index < rules.GetArrayLength(); index++)
        {
            JsonElement rule = rules[index];

            if (rule.TryGetProperty("action", out JsonElement action))
            {
                string? value = action.GetString();

                if (value == "hijack-dns")
                {
                    hijack = index;
                }

                if (value == "reject" && rule.TryGetProperty("network", out JsonElement network) &&
                    network.GetString() == "udp")
                {
                    rejectUdp = index;
                }
            }
        }

        Assert.IsTrue(hijack >= 0, "DNS must be hijacked.");
        Assert.IsTrue(rejectUdp >= 0, "UDP must be rejected so applications fall back to TCP.");
        Assert.IsTrue(hijack < rejectUdp, "DNS must be hijacked before the generic UDP rejection.");
    }

    [TestMethod]
    public void Build_KeepsLocalNetworkTrafficDirect()
    {
        using JsonDocument document = JsonDocument.Parse(SingBoxConfig.Build(8899, ProxyExe));
        JsonElement rules = document.RootElement.GetProperty("route").GetProperty("rules");

        bool hasPrivateRule = rules
            .EnumerateArray()
            .Any(rule => rule.TryGetProperty("ip_is_private", out JsonElement value) &&
                         value.GetBoolean() &&
                         rule.GetProperty("outbound").GetString() == "direct");

        Assert.IsTrue(hasPrivateRule);
    }

    [TestMethod]
    public void Build_SubstitutesEveryPort()
    {
        string json = SingBoxConfig.Build(12345, ProxyExe);

        Assert.IsFalse(json.Contains("__PROXY_PORT__", StringComparison.Ordinal));
        Assert.IsFalse(json.Contains("__PROXY_PROCESS__", StringComparison.Ordinal));
        Assert.IsTrue(json.Contains("\"server_port\": 12345", StringComparison.Ordinal));
    }


    [TestMethod]
    public void Build_KeepsTheProxyProcessOutOfTheTunnel()
    {
        using JsonDocument document = JsonDocument.Parse(SingBoxConfig.Build(8899, ProxyExe));
        JsonElement rules = document.RootElement.GetProperty("route").GetProperty("rules");

        int proxyRule = -1;
        int hijack = -1;
        string? pattern = null;

        for (int index = 0; index < rules.GetArrayLength(); index++)
        {
            JsonElement rule = rules[index];

            if (rule.TryGetProperty("process_path_regex", out JsonElement regexes))
            {
                proxyRule = index;
                pattern = regexes[0].GetString();
                Assert.AreEqual("direct", rule.GetProperty("outbound").GetString());
            }

            if (rule.TryGetProperty("action", out JsonElement action) && action.GetString() == "hijack-dns")
            {
                hijack = index;
            }
        }

        Assert.IsTrue(proxyRule >= 0, "The proxy process needs a direct route.");
        Assert.IsTrue(proxyRule < hijack, "The proxy rule must run before DNS is hijacked.");
        Assert.IsNotNull(pattern);

        // Windows may report the image path with different casing.
        Assert.IsTrue(System.Text.RegularExpressions.Regex.IsMatch(
            ProxyExe.ToUpperInvariant(), pattern!));
        Assert.IsFalse(System.Text.RegularExpressions.Regex.IsMatch(
            @"C:\Other\python.exe", pattern!));
    }

    [TestMethod]
    public void Build_RejectsInvalidPorts()
    {
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => SingBoxConfig.Build(0, ProxyExe));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => SingBoxConfig.Build(70000, ProxyExe));
    }
}
