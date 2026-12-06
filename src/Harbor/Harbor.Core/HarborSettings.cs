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

public sealed class HarborSettings
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
    };

    [JsonPropertyName("country")]
    public string CountryCode { get; set; } = "auto";

    [JsonPropertyName("startWithWindows")]
    public bool StartWithWindows { get; set; }

    [JsonPropertyName("connectOnLaunch")]
    public bool ConnectOnLaunch { get; set; }

    [JsonPropertyName("closeToTray")]
    public bool CloseToTray { get; set; } = true;

    public static HarborSettings Load(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                string json = File.ReadAllText(path);
                HarborSettings? settings = JsonSerializer.Deserialize<HarborSettings>(json, Options);

                if (settings is not null)
                {
                    return settings;
                }
            }
        }
        catch (IOException exception)
        {
            HarborLog.Warn($"Could not read settings: {exception.Message}");
        }
        catch (UnauthorizedAccessException exception)
        {
            HarborLog.Warn($"Could not read settings: {exception.Message}");
        }
        catch (JsonException exception)
        {
            HarborLog.Warn($"Settings file is not valid JSON: {exception.Message}");
        }

        return new HarborSettings();
    }

    public void Save(string path)
    {
        string temporary = path + ".tmp";

        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(temporary, JsonSerializer.Serialize(this, Options));
        File.Move(temporary, path, overwrite: true);
    }
}
