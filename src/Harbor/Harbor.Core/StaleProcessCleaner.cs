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

namespace Harbor.Core;

/// <summary>
/// Kills engine processes left behind by a previous run that crashed or was
/// terminated before it could clean up.
/// </summary>
public static class StaleProcessCleaner
{
    public static void KillFrom(string engineDirectory)
    {
        string root;

        try
        {
            root = Path.GetFullPath(engineDirectory) + Path.DirectorySeparatorChar;
        }
        catch (ArgumentException)
        {
            return;
        }
        catch (NotSupportedException)
        {
            return;
        }
        catch (PathTooLongException)
        {
            return;
        }

        foreach (string name in new[] { "python", "sing-box" })
        {
            Process[] processes;

            try
            {
                processes = Process.GetProcessesByName(name);
            }
            catch (InvalidOperationException)
            {
                continue;
            }

            foreach (Process process in processes)
            {
                try
                {
                    string? path = process.MainModule?.FileName;
                    if (path is not null &&
                        Path.GetFullPath(path).StartsWith(root, StringComparison.OrdinalIgnoreCase))
                    {
                        HarborLog.Warn($"Stopping stale {name} process {process.Id}.");
                        process.Kill(entireProcessTree: true);
                        process.WaitForExit(3000);
                    }
                }
                catch (System.ComponentModel.Win32Exception)
                {
                }
                catch (InvalidOperationException)
                {
                }
                catch (NotSupportedException)
                {
                }
                catch (IOException)
                {
                }
                finally
                {
                    process.Dispose();
                }
            }
        }
    }
}
