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

using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Harbor.Core;

/// <summary>
/// The sing-box configuration that turns the loopback HTTP proxy into a
/// system-wide tunnel.
///
/// * the proxy process itself keeps a direct path to Urban's servers, otherwise
///   its own upstream connections would be captured and loop forever,
/// * every other TCP connection leaves through the Urban exit node (HTTP CONNECT),
/// * DNS is answered by DoH over that same tunnel, so queries never leak,
/// * QUIC/UDP is rejected so applications fall back to TCP,
/// * LAN destinations stay direct so printers and shares keep working.
/// </summary>
public static class SingBoxConfig
{
    private const string PortToken = "__PROXY_PORT__";
    private const string ProxyProcessToken = "__PROXY_PROCESS__";

    private const string Template = """
{
  "log": {
    "level": "info",
    "timestamp": true
  },
  "dns": {
    "servers": [
      {
        "tag": "remote",
        "type": "https",
        "server": "1.1.1.1",
        "path": "/dns-query",
        "detour": "urban"
      }
    ],
    "final": "remote",
    "strategy": "ipv4_only"
  },
  "inbounds": [
    {
      "type": "tun",
      "tag": "tun-in",
      "interface_name": "Harbor",
      "address": [
        "172.19.0.1/30",
        "fdfe:dcba:9876::1/126"
      ],
      "mtu": 1500,
      "auto_route": true,
      "strict_route": true,
      "stack": "gvisor"
    }
  ],
  "outbounds": [
    {
      "type": "http",
      "tag": "urban",
      "server": "127.0.0.1",
      "server_port": __PROXY_PORT__
    },
    {
      "type": "direct",
      "tag": "direct"
    }
  ],
  "route": {
    "rules": [
      {
        "action": "sniff"
      },
      {
        "process_path_regex": [__PROXY_PROCESS__],
        "outbound": "direct"
      },
      {
        "protocol": "dns",
        "action": "hijack-dns"
      },
      {
        "network": "udp",
        "action": "reject"
      },
      {
        "ip_is_private": true,
        "outbound": "direct"
      }
    ],
    "final": "urban",
    "default_domain_resolver": "remote",
    "auto_detect_interface": true
  }
}
""";

    /// <summary>
    /// Builds the tunnel configuration. <paramref name="proxyExecutable"/> is the
    /// bundled Python that runs the local proxy; it must reach Urban's servers
    /// directly or the tunnel would forward its own traffic back into itself.
    /// </summary>
    public static string Build(int proxyPort, string proxyExecutable)
    {
        if (proxyPort is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(proxyPort));
        }

        if (string.IsNullOrWhiteSpace(proxyExecutable))
        {
            throw new ArgumentException("The proxy executable is required.", nameof(proxyExecutable));
        }

        // Windows reports the image path with the casing it was started with, so
        // match case-insensitively instead of comparing the string exactly.
        string pattern = "(?i)^" + EscapeRegexLiteral(proxyExecutable) + "$";

        return Template
            .Replace(PortToken, proxyPort.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal)
            .Replace(ProxyProcessToken, JsonSerializer.Serialize(pattern), StringComparison.Ordinal);
    }

    /// <summary>
    /// Escapes the characters that are special in RE2, which is what sing-box
    /// uses. Whitespace is left alone because RE2 does not accept "\ ".
    /// </summary>
    private static string EscapeRegexLiteral(string value)
    {
        StringBuilder builder = new(value.Length + 8);

        foreach (char character in value)
        {
            if (character is '\\' or '.' or '+' or '*' or '?' or '(' or ')' or '[' or ']' or '{' or '}' or '|' or '^' or '$')
            {
                builder.Append('\\');
            }

            builder.Append(character);
        }

        return builder.ToString();
    }
}
