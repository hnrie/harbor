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

namespace Harbor.Core;

/// <summary>
/// Where Harbor keeps its executable, its bundled engine and the per-user state.
/// </summary>
public sealed class HarborEnvironment
{
    public const string ProxyHost = "127.0.0.1";
    public const int ProxyPort = 8899;
    public const string TunnelInterfaceName = "Harbor";

    public HarborEnvironment(string installDirectory, string dataDirectory)
    {
        InstallDirectory = installDirectory;
        DataDirectory = dataDirectory;
    }

    public static HarborEnvironment CreateDefault()
    {
        string install = Path.GetDirectoryName(Environment.ProcessPath) ?? AppContext.BaseDirectory;
        string data = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Harbor");

        return new HarborEnvironment(install, data);
    }

    public string InstallDirectory { get; }

    public string DataDirectory { get; }

    public string EngineDirectory => Path.Combine(InstallDirectory, "engine");

    public string PythonExecutable => Path.Combine(EngineDirectory, "python", "python.exe");

    public string UrbanProxyScript => Path.Combine(EngineDirectory, "urban_proxy.py");

    public string UrbanClientScript => Path.Combine(EngineDirectory, "urban_client.py");

    public string SingBoxExecutable => Path.Combine(EngineDirectory, "sing-box.exe");

    public string StateDirectory => Path.Combine(DataDirectory, "state");

    public string LogDirectory => Path.Combine(DataDirectory, "logs");

    public string SettingsFile => Path.Combine(DataDirectory, "settings.json");

    public string SingBoxConfigFile => Path.Combine(DataDirectory, "sing-box.json");

    public string HarborLogFile => Path.Combine(LogDirectory, "harbor.log");

    public string ProxyLogFile => Path.Combine(LogDirectory, "urban-proxy.log");

    public string TunnelLogFile => Path.Combine(LogDirectory, "sing-box.log");

    public void EnsureDirectories()
    {
        Directory.CreateDirectory(DataDirectory);
        Directory.CreateDirectory(StateDirectory);
        Directory.CreateDirectory(LogDirectory);
    }

    /// <summary>Files the client cannot run without. Empty when the bundle is complete.</summary>
    public IReadOnlyList<string> MissingEngineFiles()
    {
        string[] required =
        [
            PythonExecutable,
            UrbanProxyScript,
            UrbanClientScript,
            SingBoxExecutable,
            Path.Combine(EngineDirectory, "wintun.dll"),
        ];

        return required.Where(path => !File.Exists(path)).ToList();
    }
}
