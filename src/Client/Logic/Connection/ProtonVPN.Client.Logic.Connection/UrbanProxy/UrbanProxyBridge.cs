/*
 * Harbor rebrand of the Proton VPN Windows client.
 *
 * Connect no longer asks the Windows service to open a WireGuard or OpenVPN
 * tunnel. It starts the local HTTP proxy shipped with this change
 * (urban_proxy.py + urban_client.py) and points the process at it.
 */

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ProtonVPN.Logging.Contracts;
using ProtonVPN.Logging.Contracts.Events.ConnectionLogs;

namespace ProtonVPN.Client.Logic.Connection.UrbanProxy;

public sealed class UrbanProxyBridge : IDisposable
{
    public const string BrandName = "Harbor";
    public const int ListenPort = 8899;

    private readonly ILogger _logger;
    private readonly object _gate = new();
    private Process? _process;
    private string? _country;

    public UrbanProxyBridge(ILogger logger)
    {
        _logger = logger;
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

    public string? Country
    {
        get
        {
            lock (_gate)
            {
                return _country;
            }
        }
    }

    public string ListenUrl => $"http://127.0.0.1:{ListenPort}";

    public static string? ScriptsDirectory()
    {
        string[] candidates =
        [
            Path.Combine(AppContext.BaseDirectory, "UrbanProxy"),
            Path.Combine(AppContext.BaseDirectory, "urban"),
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "UrbanProxy")),
        ];

        foreach (string dir in candidates)
        {
            if (File.Exists(Path.Combine(dir, "urban_proxy.py")) &&
                File.Exists(Path.Combine(dir, "urban_client.py")))
            {
                return dir;
            }
        }

        return null;
    }

    public async Task ConnectAsync(string? countryCode, CancellationToken cancellationToken)
    {
        string country = string.IsNullOrWhiteSpace(countryCode) ? "auto" : countryCode.Trim();
        string? scripts = ScriptsDirectory();
        if (scripts is null)
        {
            throw new InvalidOperationException(
                "Harbor proxy scripts are missing. urban_proxy.py and urban_client.py must sit next to the app.");
        }

        await StopAsync();

        string python = ResolvePython();
        ProcessStartInfo start = new()
        {
            FileName = python,
            WorkingDirectory = scripts,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.ArgumentList.Add(Path.Combine(scripts, "urban_proxy.py"));
        start.ArgumentList.Add("--country");
        start.ArgumentList.Add(country);
        start.ArgumentList.Add("--host");
        start.ArgumentList.Add("127.0.0.1");
        start.ArgumentList.Add("--port");
        start.ArgumentList.Add(ListenPort.ToString());

        Process process = new() { StartInfo = start, EnableRaisingEvents = true };
        process.OutputDataReceived += (_, e) => LogLine(e.Data);
        process.ErrorDataReceived += (_, e) => LogLine(e.Data);

        if (!process.Start())
        {
            throw new InvalidOperationException("Harbor could not start the proxy process.");
        }

        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        lock (_gate)
        {
            _process = process;
            _country = country;
        }

        await WaitUntilListeningAsync(process, cancellationToken);
        ApplyProcessProxy();
        _logger.Info<ConnectionLog>($"[{BrandName}] proxy ready on {ListenUrl} country={country}");
    }

    public Task DisconnectAsync()
    {
        ClearProcessProxy();
        return StopAsync();
    }

    public void Dispose()
    {
        ClearProcessProxy();
        try
        {
            StopAsync().GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            _logger.Warn<ConnectionLog>($"[{BrandName}] dispose failed: {ex.Message}");
        }
    }

    private async Task StopAsync()
    {
        Process? process;
        lock (_gate)
        {
            process = _process;
            _process = null;
            _country = null;
        }

        if (process is null)
        {
            return;
        }

        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync();
            }
        }
        catch (Exception ex)
        {
            _logger.Warn<ConnectionLog>($"[{BrandName}] stopping proxy failed: {ex.Message}");
        }
        finally
        {
            process.Dispose();
        }
    }

    private async Task WaitUntilListeningAsync(Process process, CancellationToken cancellationToken)
    {
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(25));

        while (!timeout.IsCancellationRequested)
        {
            if (process.HasExited)
            {
                throw new InvalidOperationException(
                    $"Harbor proxy exited before it was ready (code {process.ExitCode}).");
            }

            if (await CanConnectAsync())
            {
                return;
            }

            await Task.Delay(200, timeout.Token);
        }

        throw new TimeoutException("Harbor proxy did not start listening in time.");
    }

    private static async Task<bool> CanConnectAsync()
    {
        try
        {
            using TcpClient client = new();
            Task connect = client.ConnectAsync("127.0.0.1", ListenPort);
            Task finished = await Task.WhenAny(connect, Task.Delay(300));
            return finished == connect && client.Connected;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    private void ApplyProcessProxy()
    {
        WebRequest.DefaultWebProxy = new WebProxy(ListenUrl);
        Environment.SetEnvironmentVariable("HTTP_PROXY", ListenUrl);
        Environment.SetEnvironmentVariable("HTTPS_PROXY", ListenUrl);
        Environment.SetEnvironmentVariable("ALL_PROXY", ListenUrl);
    }

    private static void ClearProcessProxy()
    {
        WebRequest.DefaultWebProxy = null;
        Environment.SetEnvironmentVariable("HTTP_PROXY", null);
        Environment.SetEnvironmentVariable("HTTPS_PROXY", null);
        Environment.SetEnvironmentVariable("ALL_PROXY", null);
    }

    private static string ResolvePython()
    {
        string[] names = OperatingSystem.IsWindows()
            ? ["py", "python", "python3"]
            : ["python3", "python"];

        foreach (string name in names)
        {
            if (ExistsOnPath(name))
            {
                return name;
            }
        }

        return names[^1];
    }

    private static bool ExistsOnPath(string fileName)
    {
        string? path = Environment.GetEnvironmentVariable("PATH");
        if (string.IsNullOrEmpty(path))
        {
            return false;
        }

        foreach (string dir in path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            string candidate = Path.Combine(dir, fileName);
            if (File.Exists(candidate) || File.Exists(candidate + ".exe"))
            {
                return true;
            }
        }

        return false;
    }

    private void LogLine(string? line)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return;
        }

        _logger.Info<ConnectionLog>($"[{BrandName}] {line}");
    }
}
