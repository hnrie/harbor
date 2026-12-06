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

using System.Net.NetworkInformation;

namespace Harbor.Core;

/// <summary>Cumulative byte counters of the tunnel adapter.</summary>
public readonly record struct TunnelCounters(long Received, long Sent)
{
    public static TunnelCounters Read(string interfaceName)
    {
        try
        {
            NetworkInterface? adapter = NetworkInterface
                .GetAllNetworkInterfaces()
                .FirstOrDefault(candidate =>
                    string.Equals(candidate.Name, interfaceName, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(candidate.Description, interfaceName, StringComparison.OrdinalIgnoreCase));

            if (adapter is null)
            {
                return default;
            }

            IPv4InterfaceStatistics statistics = adapter.GetIPv4Statistics();

            return new TunnelCounters(statistics.BytesReceived, statistics.BytesSent);
        }
        catch (NetworkInformationException)
        {
            return default;
        }
    }
}
