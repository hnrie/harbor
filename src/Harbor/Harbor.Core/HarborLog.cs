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
/// Minimal append-only file log. The client is a single process, so a lock around
/// the writer is enough to keep the UI thread and the engine callbacks apart.
/// </summary>
public static class HarborLog
{
    private static readonly object Gate = new();
    private static string? _path;

    public static void Initialize(string path)
    {
        _path = path;
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
    }

    public static void Info(string message)
    {
        Write("INFO ", message);
    }

    public static void Warn(string message)
    {
        Write("WARN ", message);
    }

    public static void Error(string message)
    {
        Write("ERROR", message);
    }

    /// <summary>Appends one line of engine output to its own log file.</summary>
    public static void Append(string path, string line)
    {
        lock (Gate)
        {
            try
            {
                File.AppendAllText(path, $"{DateTime.Now:HH:mm:ss.fff} {line}{Environment.NewLine}");
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }

    private static void Write(string level, string message)
    {
        string line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} {level} {message}";

        if (_path is null)
        {
            return;
        }

        lock (Gate)
        {
            try
            {
                File.AppendAllText(_path, line + Environment.NewLine);
            }
            catch (IOException)
            {
                // Logging must never take the client down.
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }
}
