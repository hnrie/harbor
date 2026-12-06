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

using System.Security.Principal;
using Harbor.Core;

namespace Harbor.Client;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        HarborEnvironment environment = HarborEnvironment.CreateDefault();

        // Used by the release smoke test and by support: writes the exact tunnel
        // configuration this build would run.
        if (args.Length == 2 && string.Equals(args[0], "--write-singbox-config", StringComparison.OrdinalIgnoreCase))
        {
            File.WriteAllText(
                args[1],
                SingBoxConfig.Build(HarborEnvironment.ProxyPort, environment.PythonExecutable));
            return;
        }

        using Mutex singleInstance = new(initiallyOwned: true, "Harbor.Client.SingleInstance", out bool createdNew);

        if (!createdNew)
        {
            MessageBox.Show(
                "Harbor is already running. Look for it in the notification area.",
                "Harbor",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return;
        }

        environment.EnsureDirectories();
        HarborLog.Initialize(environment.HarborLogFile);
        HarborLog.Info($"Harbor {typeof(Program).Assembly.GetName().Version} starting from {environment.InstallDirectory}.");

        IReadOnlyList<string> missing = environment.MissingEngineFiles();

        if (missing.Count > 0)
        {
            MessageBox.Show(
                "This copy of Harbor is incomplete. Missing files:" + Environment.NewLine +
                string.Join(Environment.NewLine, missing) + Environment.NewLine + Environment.NewLine +
                "Extract the whole release archive and run Harbor.exe from that folder.",
                "Harbor",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
            return;
        }

        if (!IsElevated())
        {
            MessageBox.Show(
                "Harbor needs administrator rights to create the system-wide tunnel.",
                "Harbor",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return;
        }

        StaleProcessCleaner.KillFrom(environment.EngineDirectory);

        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm(environment));
    }

    private static bool IsElevated()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        WindowsPrincipal principal = new(identity);

        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }
}
