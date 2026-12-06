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
using System.Text.Json.Serialization;

namespace Harbor.Core;

public sealed class UrbanCountry
{
    [JsonPropertyName("code")]
    public string Code { get; init; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; init; } = string.Empty;

    [JsonPropertyName("servers")]
    public int Servers { get; init; }

    [JsonPropertyName("access")]
    public string Access { get; init; } = string.Empty;
}

/// <summary>
/// Reads the JSON that <c>urban_client.py --list-countries --json</c> prints.
/// </summary>
public static class UrbanCountries
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
    };

    public static IReadOnlyList<UrbanCountry> Parse(string json)
    {
        List<UrbanCountry>? countries = JsonSerializer.Deserialize<List<UrbanCountry>>(json, Options);

        if (countries is null)
        {
            return [];
        }

        return countries
            .Where(country => !string.IsNullOrWhiteSpace(country.Code) &&
                              !string.IsNullOrWhiteSpace(country.Name))
            .OrderBy(country => country.Name, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
    }
}
