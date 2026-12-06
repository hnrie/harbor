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
using System.Net.Http;

namespace Harbor.Core;

/// <summary>
/// Asks an IP echo service which address the traffic actually leaves from,
/// through the local proxy.
/// </summary>
public static class ExitIpProbe
{
    private const string Endpoint = "https://api.ipify.org";

    public static async Task<string?> GetExitIpAsync(int proxyPort, CancellationToken cancellationToken)
    {
        using HttpClientHandler handler = new()
        {
            Proxy = new WebProxy($"http://{HarborEnvironment.ProxyHost}:{proxyPort}"),
            UseProxy = true,
        };

        using HttpClient client = new(handler)
        {
            Timeout = TimeSpan.FromSeconds(20),
        };

        using HttpResponseMessage response = await client
            .GetAsync(Endpoint, cancellationToken)
            .ConfigureAwait(false);

        response.EnsureSuccessStatusCode();

        string body = (await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false)).Trim();

        return IPAddress.TryParse(body, out IPAddress? address) ? address.ToString() : null;
    }
}
