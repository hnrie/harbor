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

namespace Harbor.Core;

/// <summary>
/// Runs <c>urban_proxy.py</c> on the bundled Python runtime. The proxy is the
/// only component that talks to Urban's API and it listens on loopback only.
/// </summary>
public sealed class UrbanProxy : IAsyncDisposable
{
    private static readonly TimeSpan StartupTimeout = TimeSpan.FromSeconds(45);

    private readonly HarborEnvironment _environment;
    private readonly int _port;
    private readonly object _gate = new();
    private EngineProcess? _process;

    public UrbanProxy(HarborEnvironment environment, int port = HarborEnvironment.ProxyPort)
    {
        _environment = environment;
        _port = port;
    }

    /// <summary>Raised when the proxy reports a new exit server.</summary>
    public event Action? BindingChanged;

    public ProxyBinding? Binding { get; private set; }

    public bool IsRunning
    {
        get
        {
            lock (_gate)
            {
                return _process is { HasExited: false };
            }
        }
    }

    public async Task StartAsync(string? countryCode, CancellationToken cancellationToken)
    {
        await StopAsync().ConfigureAwait(false);

        string country = NormalizeCountry(countryCode);

        Dictionary<string, string> environment = new()
        {
            ["PYTHONUTF8"] = "1",
            ["PYTHONIOENCODING"] = "utf-8",
            ["PYTHONUNBUFFERED"] = "1",
            ["PYTHONDONTWRITEBYTECODE"] = "1",
        };

        EngineProcess process = EngineProcess.Start(
            _environment.PythonExecutable,
            [
                _environment.UrbanProxyScript,
                "--country", country,
                "--host", HarborEnvironment.ProxyHost,
                "--port", _port.ToString(CultureInfo.InvariantCulture),
            ],
            _environment.StateDirectory,
            environment,
            line =>
            {
                HarborLog.Append(_environment.ProxyLogFile, line);

                ProxyBinding? binding = ProxyLogParser.ParseBound(line);
                if (binding is not null)
                {
                    Binding = binding;
                    BindingChanged?.Invoke();
                }
            });

        lock (_gate)
        {
            _process = process;
        }

        HarborLog.Info($"urban proxy starting (country={country}, port={_port}).");

        bool listening;

        try
        {
            listening = await PortProbe
                .WaitAsync(HarborEnvironment.ProxyHost, _port, StartupTimeout, () => !process.HasExited, cancellationToken)
                .ConfigureAwait(false);
        }
        catch
        {
            await process.StopAsync().ConfigureAwait(false);
            Clear(process);
            throw;
        }

        if (!listening)
        {
            string tail = process.RecentOutput();
            bool exited = process.HasExited;
            await process.StopAsync().ConfigureAwait(false);
            Clear(process);
            throw new InvalidOperationException(
                exited
                    ? $"The Urban proxy exited while starting.{Environment.NewLine}{tail}"
                    : $"The Urban proxy did not start listening on port {_port}.{Environment.NewLine}{tail}");
        }

        HarborLog.Info($"urban proxy ready on {HarborEnvironment.ProxyHost}:{_port}.");
    }

    public async Task StopAsync()
    {
        EngineProcess? process;

        lock (_gate)
        {
            process = _process;
            _process = null;
        }

        if (process is null)
        {
            return;
        }

        await process.StopAsync().ConfigureAwait(false);
        Binding = null;
    }

    public ValueTask DisposeAsync()
    {
        return new ValueTask(StopAsync());
    }

    private static string NormalizeCountry(string? countryCode)
    {
        return string.IsNullOrWhiteSpace(countryCode) ? "auto" : countryCode.Trim();
    }

    private void Clear(EngineProcess process)
    {
        lock (_gate)
        {
            if (ReferenceEquals(_process, process))
            {
                _process = null;
            }
        }
    }
}
