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
/// Asks the bundled <c>urban_client.py</c> which exit countries the API offers.
/// </summary>
public static class UrbanCatalog
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(60);

    public static async Task<IReadOnlyList<UrbanCountry>> LoadAsync(
        HarborEnvironment environment,
        CancellationToken cancellationToken)
    {
        ProcessStartInfo startInfo = new()
        {
            FileName = environment.PythonExecutable,
            WorkingDirectory = environment.StateDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = System.Text.Encoding.UTF8,
            StandardErrorEncoding = System.Text.Encoding.UTF8,
        };

        startInfo.ArgumentList.Add(environment.UrbanClientScript);
        startInfo.ArgumentList.Add("--list-countries");
        startInfo.ArgumentList.Add("--json");

        startInfo.Environment["PYTHONUTF8"] = "1";
        startInfo.Environment["PYTHONIOENCODING"] = "utf-8";
        startInfo.Environment["PYTHONDONTWRITEBYTECODE"] = "1";

        using Process process = new() { StartInfo = startInfo };

        if (!process.Start())
        {
            throw new InvalidOperationException("Harbor could not start the country lookup.");
        }

        Task<string> output = process.StandardOutput.ReadToEndAsync(cancellationToken);
        Task<string> error = process.StandardError.ReadToEndAsync(cancellationToken);

        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Timeout);

        try
        {
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException("The country lookup did not finish in time.");
        }

        string json = await output.ConfigureAwait(false);

        if (process.ExitCode != 0)
        {
            string details = (await error.ConfigureAwait(false)).Trim();
            throw new InvalidOperationException(
                string.IsNullOrEmpty(details)
                    ? $"The country lookup failed (exit code {process.ExitCode})."
                    : details);
        }

        return UrbanCountries.Parse(json);
    }
}
