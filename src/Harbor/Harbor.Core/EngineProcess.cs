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
using System.Text;

namespace Harbor.Core;

/// <summary>
/// A child process whose output is streamed line by line to a callback and kept
/// in a small tail buffer for error messages.
/// </summary>
public sealed class EngineProcess : IDisposable
{
    private const int TailLength = 25;

    private readonly Process _process;
    private readonly Queue<string> _tail = new();
    private readonly object _gate = new();

    private EngineProcess(Process process)
    {
        _process = process;
    }

    public bool HasExited
    {
        get
        {
            try
            {
                return _process.HasExited;
            }
            catch (InvalidOperationException)
            {
                return true;
            }
        }
    }

    public int ExitCode => _process.ExitCode;

    public int Id => _process.Id;

    public static EngineProcess Start(
        string fileName,
        IEnumerable<string> arguments,
        string workingDirectory,
        IReadOnlyDictionary<string, string>? environment,
        Action<string>? onLine)
    {
        if (!File.Exists(fileName))
        {
            throw new FileNotFoundException($"Harbor is missing {Path.GetFileName(fileName)}.", fileName);
        }

        ProcessStartInfo startInfo = new()
        {
            FileName = fileName,
            WorkingDirectory = workingDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };

        foreach (string argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        if (environment is not null)
        {
            foreach (KeyValuePair<string, string> pair in environment)
            {
                startInfo.Environment[pair.Key] = pair.Value;
            }
        }

        Process process = new() { StartInfo = startInfo, EnableRaisingEvents = true };
        EngineProcess wrapper = new(process);

        process.OutputDataReceived += (_, e) => wrapper.OnLine(e.Data, onLine);
        process.ErrorDataReceived += (_, e) => wrapper.OnLine(e.Data, onLine);

        if (!process.Start())
        {
            process.Dispose();
            throw new InvalidOperationException($"Harbor could not start {Path.GetFileName(fileName)}.");
        }

        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        return wrapper;
    }

    public string RecentOutput()
    {
        lock (_gate)
        {
            return string.Join(Environment.NewLine, _tail);
        }
    }

    public async Task StopAsync()
    {
        try
        {
            if (!HasExited)
            {
                _process.Kill(entireProcessTree: true);
                await _process.WaitForExitAsync().ConfigureAwait(false);
            }
        }
        catch (InvalidOperationException)
        {
        }
        catch (System.ComponentModel.Win32Exception)
        {
        }
        finally
        {
            _process.Dispose();
        }
    }

    public void Dispose()
    {
        StopAsync().GetAwaiter().GetResult();
    }

    private void OnLine(string? line, Action<string>? onLine)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return;
        }

        lock (_gate)
        {
            _tail.Enqueue(line);
            while (_tail.Count > TailLength)
            {
                _tail.Dequeue();
            }
        }

        onLine?.Invoke(line);
    }
}
