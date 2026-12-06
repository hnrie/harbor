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

using System.Text.RegularExpressions;

namespace Harbor.Core;

public sealed record ProxyBinding(string Country, string Server, string Endpoint);

/// <summary>
/// Reads the status lines <c>urban_proxy.py</c> writes to stdout, for example
/// <c>[urban] bound AU/p-au22 -&gt; 103.108.229.219:8081</c>.
/// </summary>
public static partial class ProxyLogParser
{
    [GeneratedRegex(@"^\[urban\] bound (?<country>[A-Za-z]{2})/(?<server>\S+) -> (?<endpoint>\S+)\s*$")]
    private static partial Regex BoundPattern();

    [GeneratedRegex(@"^\[urban\] ready via (?<endpoint>\S+)\s*$")]
    private static partial Regex ReadyPattern();

    public static ProxyBinding? ParseBound(string? line)
    {
        if (string.IsNullOrEmpty(line))
        {
            return null;
        }

        Match match = BoundPattern().Match(line);

        return match.Success
            ? new ProxyBinding(
                match.Groups["country"].Value.ToUpperInvariant(),
                match.Groups["server"].Value,
                match.Groups["endpoint"].Value)
            : null;
    }

    public static string? ParseReadyEndpoint(string? line)
    {
        if (string.IsNullOrEmpty(line))
        {
            return null;
        }

        Match match = ReadyPattern().Match(line);

        return match.Success ? match.Groups["endpoint"].Value : null;
    }
}
