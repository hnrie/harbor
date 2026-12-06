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

using System.Net;
using System.Net.Sockets;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Harbor.Core.Tests;

[TestClass]
public sealed class ProxyLogParserTests
{
    [TestMethod]
    public void ParseBound_ReadsTheExitServerTheProxyChose()
    {
        ProxyBinding? binding = ProxyLogParser.ParseBound("[urban] bound AU/p-au22 -> 103.108.229.219:8081");

        Assert.IsNotNull(binding);
        Assert.AreEqual("AU", binding.Country);
        Assert.AreEqual("p-au22", binding.Server);
        Assert.AreEqual("103.108.229.219:8081", binding.Endpoint);
    }

    [TestMethod]
    public void ParseBound_ToleratesCarriageReturns()
    {
        ProxyBinding? binding = ProxyLogParser.ParseBound("[urban] bound DE/p-de1 -> 193.108.116.245:8081\r");

        Assert.IsNotNull(binding);
        Assert.AreEqual("DE", binding.Country);
    }

    [TestMethod]
    public void ParseBound_IgnoresOtherLines()
    {
        Assert.IsNull(ProxyLogParser.ParseBound("[urban] ready via 103.108.229.219:8081"));
        Assert.IsNull(ProxyLogParser.ParseBound("[urban] upstream 127.0.0.1:37483 HTTP 407, switching"));
        Assert.IsNull(ProxyLogParser.ParseBound(string.Empty));
        Assert.IsNull(ProxyLogParser.ParseBound(null));
    }

    [TestMethod]
    public void ParseReadyEndpoint_ReadsTheEndpoint()
    {
        Assert.AreEqual("103.108.229.219:8081", ProxyLogParser.ParseReadyEndpoint("[urban] ready via 103.108.229.219:8081"));
        Assert.IsNull(ProxyLogParser.ParseReadyEndpoint("[urban] bound AU/p-au22 -> 103.108.229.219:8081"));
    }
}

[TestClass]
public sealed class PortProbeTests
{
    [TestMethod]
    public async Task WaitAsync_ReturnsTrueWhenSomethingListens()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        bool listening = await PortProbe.WaitAsync(
            "127.0.0.1", port, TimeSpan.FromSeconds(5), () => true, CancellationToken.None);

        Assert.IsTrue(listening);
    }

    [TestMethod]
    public async Task WaitAsync_ReturnsFalseWhenThePortStaysClosed()
    {
        int port;

        using (TcpListener listener = new(IPAddress.Loopback, 0))
        {
            listener.Start();
            port = ((IPEndPoint)listener.LocalEndpoint).Port;
        }

        bool listening = await PortProbe.WaitAsync(
            "127.0.0.1", port, TimeSpan.FromMilliseconds(700), () => true, CancellationToken.None);

        Assert.IsFalse(listening);
    }

    [TestMethod]
    public async Task WaitAsync_GivesUpWhenTheProcessDied()
    {
        bool listening = await PortProbe.WaitAsync(
            "127.0.0.1", 1, TimeSpan.FromSeconds(30), () => false, CancellationToken.None);

        Assert.IsFalse(listening);
    }
}

[TestClass]
public sealed class HarborSettingsTests
{
    [TestMethod]
    public void Save_ThenLoad_RoundTripsEveryValue()
    {
        string directory = Path.Combine(Path.GetTempPath(), "harbor-tests", Guid.NewGuid().ToString("N"));
        string path = Path.Combine(directory, "settings.json");

        try
        {
            HarborSettings saved = new()
            {
                CountryCode = "DE",
                StartWithWindows = true,
                ConnectOnLaunch = true,
                CloseToTray = false,
            };

            saved.Save(path);

            HarborSettings loaded = HarborSettings.Load(path);

            Assert.AreEqual("DE", loaded.CountryCode);
            Assert.IsTrue(loaded.StartWithWindows);
            Assert.IsTrue(loaded.ConnectOnLaunch);
            Assert.IsFalse(loaded.CloseToTray);
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [TestMethod]
    public void Load_WithoutAFile_ReturnsDefaults()
    {
        string path = Path.Combine(Path.GetTempPath(), $"harbor-missing-{Guid.NewGuid():N}.json");

        HarborSettings settings = HarborSettings.Load(path);

        Assert.AreEqual("auto", settings.CountryCode);
        Assert.IsFalse(settings.StartWithWindows);
        Assert.IsTrue(settings.CloseToTray);
    }

    [TestMethod]
    public void Load_WithBrokenJson_ReturnsDefaults()
    {
        string path = Path.Combine(Path.GetTempPath(), $"harbor-broken-{Guid.NewGuid():N}.json");

        try
        {
            File.WriteAllText(path, "{ this is not json");

            HarborSettings settings = HarborSettings.Load(path);

            Assert.AreEqual("auto", settings.CountryCode);
        }
        finally
        {
            File.Delete(path);
        }
    }
}

[TestClass]
public sealed class TunnelCountersTests
{
    [TestMethod]
    public void Read_ForAnAbsentAdapter_ReturnsZero()
    {
        TunnelCounters counters = TunnelCounters.Read("Harbor-interface-that-does-not-exist");

        Assert.AreEqual(0, counters.Received);
        Assert.AreEqual(0, counters.Sent);
    }
}
