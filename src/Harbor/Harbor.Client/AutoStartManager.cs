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

using System.Diagnostics;
using Harbor.Core;

namespace Harbor.Client;

/// <summary>
/// Registers Harbor as a logon task with the highest run level, so the tunnel can
/// start without an extra UAC prompt.
/// </summary>
internal static class AutoStartManager
{
    private const string TaskName = "Harbor";

    public static bool IsEnabled()
    {
        return Run("schtasks", ["/query", "/tn", TaskName]) == 0;
    }

    public static bool SetEnabled(bool enabled)
    {
        string executable = Environment.ProcessPath ?? Application.ExecutablePath;

        int exitCode = enabled
            ? Run("schtasks",
                ["/create", "/tn", TaskName, "/tr", $"\"{executable}\"", "/sc", "onlogon", "/rl", "highest", "/f"])
            : Run("schtasks", ["/delete", "/tn", TaskName, "/f"]);

        if (exitCode != 0)
        {
            HarborLog.Warn($"schtasks could not {(enabled ? "create" : "remove")} the logon task (exit code {exitCode}).");
        }

        return exitCode == 0;
    }

    private static int Run(string fileName, IReadOnlyList<string> arguments)
    {
        ProcessStartInfo startInfo = new()
        {
            FileName = fileName,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };

        foreach (string argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        try
        {
            using Process process = Process.Start(startInfo)
                ?? throw new InvalidOperationException($"{fileName} did not start.");

            process.StandardOutput.ReadToEnd();
            process.StandardError.ReadToEnd();
            process.WaitForExit();

            return process.ExitCode;
        }
        catch (System.ComponentModel.Win32Exception exception)
        {
            HarborLog.Warn($"{fileName} failed: {exception.Message}");
            return -1;
        }
    }
}
