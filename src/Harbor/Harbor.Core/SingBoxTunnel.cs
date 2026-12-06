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
/// Runs sing-box with the generated configuration. While it is up every socket
/// on the machine is routed through the Urban exit node.
/// </summary>
public sealed class SingBoxTunnel : IAsyncDisposable
{
    private static readonly TimeSpan StartupTimeout = TimeSpan.FromSeconds(30);

    private readonly HarborEnvironment _environment;
    private readonly int _proxyPort;
    private readonly object _gate = new();
    private EngineProcess? _process;

    public SingBoxTunnel(HarborEnvironment environment, int proxyPort = HarborEnvironment.ProxyPort)
    {
        _environment = environment;
        _proxyPort = proxyPort;
    }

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

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await StopAsync().ConfigureAwait(false);

        File.WriteAllText(
            _environment.SingBoxConfigFile,
            SingBoxConfig.Build(_proxyPort, _environment.PythonExecutable));

        TaskCompletionSource<bool> started = new(TaskCreationOptions.RunContinuationsAsynchronously);

        EngineProcess process = EngineProcess.Start(
            _environment.SingBoxExecutable,
            ["run", "-c", _environment.SingBoxConfigFile],
            _environment.DataDirectory,
            null,
            line =>
            {
                HarborLog.Append(_environment.TunnelLogFile, line);

                if (line.Contains("sing-box started", StringComparison.OrdinalIgnoreCase))
                {
                    started.TrySetResult(true);
                }
            });

        lock (_gate)
        {
            _process = process;
        }

        HarborLog.Info("tunnel starting.");

        DateTime deadline = DateTime.UtcNow + StartupTimeout;

        try
        {
            while (!started.Task.IsCompleted && DateTime.UtcNow < deadline)
            {
                if (process.HasExited)
                {
                    break;
                }

                await Task.Delay(TimeSpan.FromMilliseconds(150), cancellationToken).ConfigureAwait(false);
            }
        }
        catch
        {
            await process.StopAsync().ConfigureAwait(false);
            Clear(process);
            throw;
        }

        if (!started.Task.IsCompleted)
        {
            string tail = process.RecentOutput();
            bool exited = process.HasExited;
            await process.StopAsync().ConfigureAwait(false);
            Clear(process);
            throw new InvalidOperationException(
                exited
                    ? $"The tunnel exited while starting.{Environment.NewLine}{tail}"
                    : $"The tunnel did not start within {StartupTimeout.TotalSeconds:0} seconds.{Environment.NewLine}{tail}");
        }

        HarborLog.Info($"tunnel up on interface {HarborEnvironment.TunnelInterfaceName}.");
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
        HarborLog.Info("tunnel stopped.");
    }

    public ValueTask DisposeAsync()
    {
        return new ValueTask(StopAsync());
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
