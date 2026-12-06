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
using Timer = System.Windows.Forms.Timer;

namespace Harbor.Client;

internal sealed class MainForm : Form
{
    private enum ConnectionState
    {
        Disconnected,
        Connecting,
        Connected,
        Disconnecting,
        Error,
    }

    private sealed record CountryItem(string Code, string Name)
    {
        public override string ToString()
        {
            return Name;
        }
    }

    private readonly HarborEnvironment _environment;
    private readonly HarborSettings _settings;
    private readonly UrbanProxy _proxy;
    private readonly SingBoxTunnel _tunnel;

    private readonly Label _statusDot;
    private readonly Label _statusLabel;
    private readonly Label _statusDetail;
    private readonly Label _ipValue;
    private readonly Label _serverValue;
    private readonly Button _connectButton;
    private readonly ComboBox _countryBox;
    private readonly Button _refreshButton;
    private readonly Label _downValue;
    private readonly Label _upValue;
    private readonly Label _durationValue;
    private readonly CheckBox _startWithWindows;
    private readonly CheckBox _connectOnLaunch;
    private readonly NotifyIcon _tray;
    private readonly ToolStripMenuItem _trayConnectItem;
    private readonly Timer _tick;

    private ConnectionState _state = ConnectionState.Disconnected;
    private string? _error;
    private string? _exitIp;
    private bool _busy;
    private bool _exiting;
    private string? _catalogError;
    private bool _balloonShown;
    private bool _suppressSettingEvents;
    private DateTime _connectedAt;
    private long _lastReceived;
    private long _lastSent;

    public MainForm(HarborEnvironment environment)
    {
        _environment = environment;
        _settings = HarborSettings.Load(environment.SettingsFile);
        _proxy = new UrbanProxy(environment);
        _tunnel = new SingBoxTunnel(environment);

        _statusDot = CreateLabel("\u25CF", new Font("Segoe UI", 13F), Theme.Muted, new Point(20, 14));
        _statusLabel = CreateLabel("Disconnected", Theme.Heading, Theme.Text, new Point(42, 13));
        _statusDetail = CreateLabel(string.Empty, Theme.Body, Theme.Muted, new Point(42, 44), 310, 38);
        _ipValue = CreateLabel("\u2014", Theme.Value, Theme.Text, new Point(20, 118));
        _serverValue = CreateLabel("\u2014", Theme.Body, Theme.Text, new Point(200, 120));
        _connectButton = CreateConnectButton();
        _countryBox = CreateCountryBox();
        _refreshButton = CreateRefreshButton();
        _downValue = CreateLabel("\u2014", Theme.Value, Theme.Text, new Point(20, 30));
        _upValue = CreateLabel("\u2014", Theme.Value, Theme.Text, new Point(138, 30));
        _durationValue = CreateLabel("\u2014", Theme.Value, Theme.Text, new Point(256, 30));
        _startWithWindows = CreateCheckBox("Start Harbor when I sign in", new Point(0, 0));
        _connectOnLaunch = CreateCheckBox("Connect when Harbor starts", new Point(0, 28));

        _trayConnectItem = new ToolStripMenuItem("Connect", null, async (_, _) => await ToggleAsync());
        _tick = new Timer { Interval = 1000 };

        BuildUi();
        _tray = CreateTrayIcon();
        ApplySettings();
        WireEvents();
        UpdateUi();

        _tick.Start();
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        NativeTheme.ApplyDarkTitleBar(this);
    }

    protected override async void OnShown(EventArgs e)
    {
        base.OnShown(e);
        await LoadCountriesAsync();

        if (_settings.ConnectOnLaunch && _state == ConnectionState.Disconnected)
        {
            await ConnectAsync();
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _tick.Dispose();
            _tray.Visible = false;
            _tray.Dispose();
        }

        base.Dispose(disposing);
    }

    private void BuildUi()
    {
        SuspendLayout();

        Text = "Harbor";
        ClientSize = new Size(420, 660);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Theme.Background;
        ForeColor = Theme.Text;
        Font = Theme.Body;
        DoubleBuffered = true;
        Icon = LoadAppIcon();

        TableLayoutPanel root = new()
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 6,
            BackColor = Theme.Background,
            Margin = Padding.Empty,
            Padding = Padding.Empty,
        };

        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 76));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 240));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 92));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 104));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 128));

        root.Controls.Add(BuildBrand(), 0, 0);
        root.Controls.Add(BuildStatusCard(), 0, 1);
        root.Controls.Add(BuildLocationCard(), 0, 2);
        root.Controls.Add(BuildStatsCard(), 0, 3);
        root.Controls.Add(new Panel { Dock = DockStyle.Fill, BackColor = Theme.Background }, 0, 4);
        root.Controls.Add(BuildFooter(), 0, 5);

        Controls.Add(root);

        ResumeLayout(performLayout: true);
    }

    private Control BuildBrand()
    {
        Panel panel = new() { Dock = DockStyle.Fill, BackColor = Theme.Background };

        Label title = CreateLabel("HARBOR", Theme.Title, Theme.Accent, new Point(24, 14));
        Label subtitle = CreateLabel("System-wide VPN", Theme.Caption, Theme.Muted, new Point(26, 46));

        panel.Controls.Add(title);
        panel.Controls.Add(subtitle);

        return panel;
    }

    private Control BuildStatusCard()
    {
        Panel card = new()
        {
            Dock = DockStyle.Fill,
            BackColor = Theme.Surface,
            Margin = new Padding(20, 0, 20, 12),
        };

        card.Controls.Add(_statusDot);
        card.Controls.Add(_statusLabel);
        card.Controls.Add(_statusDetail);
        card.Controls.Add(CreateDivider(new Point(20, 88), 340));
        card.Controls.Add(CreateLabel("EXIT IP", Theme.Caption, Theme.Muted, new Point(20, 100)));
        card.Controls.Add(_ipValue);
        card.Controls.Add(CreateLabel("SERVER", Theme.Caption, Theme.Muted, new Point(200, 100)));
        card.Controls.Add(_serverValue);
        card.Controls.Add(_connectButton);

        return card;
    }

    private Control BuildLocationCard()
    {
        Panel card = new()
        {
            Dock = DockStyle.Fill,
            BackColor = Theme.Surface,
            Margin = new Padding(20, 0, 20, 12),
        };

        card.Controls.Add(CreateLabel("LOCATION", Theme.Caption, Theme.Muted, new Point(20, 8)));
        card.Controls.Add(_countryBox);

        // The native drop-down arrow is always painted with light system colours,
        // so cover it with a themed chevron that opens the list.
        int coverWidth = SystemInformation.VerticalScrollBarWidth + 6;
        Panel arrow = new()
        {
            Location = new Point(_countryBox.Right - coverWidth, _countryBox.Top + 1),
            Size = new Size(coverWidth, _countryBox.Height - 2),
            BackColor = Theme.Surface,
            Cursor = Cursors.Hand,
        };

        Label chevron = new()
        {
            Text = "\u25BE",
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleCenter,
            ForeColor = Theme.Muted,
            BackColor = Color.Transparent,
            Font = new Font("Segoe UI", 8F),
        };

        arrow.Controls.Add(chevron);
        arrow.Click += (_, _) => OpenCountryDropDown();
        chevron.Click += (_, _) => OpenCountryDropDown();

        card.Controls.Add(arrow);
        arrow.BringToFront();
        card.Controls.Add(_refreshButton);

        return card;
    }

    private Control BuildStatsCard()
    {
        Panel card = new()
        {
            Dock = DockStyle.Fill,
            BackColor = Theme.Surface,
            Margin = new Padding(20, 0, 20, 12),
        };

        card.Controls.Add(CreateLabel("DOWNLOAD", Theme.Caption, Theme.Muted, new Point(20, 12)));
        card.Controls.Add(_downValue);
        card.Controls.Add(CreateDivider(new Point(128, 12), 1, 52));
        card.Controls.Add(CreateLabel("UPLOAD", Theme.Caption, Theme.Muted, new Point(138, 12)));
        card.Controls.Add(_upValue);
        card.Controls.Add(CreateDivider(new Point(246, 12), 1, 52));
        card.Controls.Add(CreateLabel("DURATION", Theme.Caption, Theme.Muted, new Point(256, 12)));
        card.Controls.Add(_durationValue);

        return card;
    }

    private Control BuildFooter()
    {
        Panel panel = new()
        {
            Dock = DockStyle.Fill,
            BackColor = Theme.Background,
            Margin = new Padding(20, 0, 20, 16),
        };

        LinkLabel logs = new()
        {
            Text = "Open logs",
            AutoSize = true,
            Location = new Point(0, 60),
            LinkColor = Theme.Accent,
            ActiveLinkColor = Theme.Accent,
            VisitedLinkColor = Theme.Accent,
            LinkBehavior = LinkBehavior.HoverUnderline,
            Font = Theme.Body,
        };

        logs.LinkClicked += (_, _) => OpenLogs();

        Label version = CreateLabel(
            $"Harbor {typeof(MainForm).Assembly.GetName().Version?.ToString(3)}  \u00B7  Urban engine",
            Theme.Caption,
            Theme.Muted,
            new Point(0, 86));

        panel.Controls.Add(_startWithWindows);
        panel.Controls.Add(_connectOnLaunch);
        panel.Controls.Add(logs);
        panel.Controls.Add(version);

        return panel;
    }

    private void WireEvents()
    {
        _connectButton.Click += async (_, _) => await ToggleAsync();
        _refreshButton.Click += async (_, _) => await LoadCountriesAsync();
        _countryBox.SelectedIndexChanged += async (_, _) => await OnCountryChangedAsync();
        _startWithWindows.CheckedChanged += (_, _) => OnStartWithWindowsChanged();
        _connectOnLaunch.CheckedChanged += (_, _) => OnConnectOnLaunchChanged();
        _proxy.BindingChanged += OnProxyBindingChanged;
        _tick.Tick += (_, _) => UpdateStats();
        FormClosing += async (_, e) => await OnFormClosingAsync(e);
    }

    private void ApplySettings()
    {
        _suppressSettingEvents = true;
        _startWithWindows.Checked = AutoStartManager.IsEnabled();
        _connectOnLaunch.Checked = _settings.ConnectOnLaunch;
        _suppressSettingEvents = false;

        _settings.StartWithWindows = _startWithWindows.Checked;

        HarborLog.Info(
            $"settings: country={_settings.CountryCode} startWithWindows={_startWithWindows.Checked} " +
            $"connectOnLaunch={_connectOnLaunch.Checked}");
    }

    private async Task ToggleAsync()
    {
        if (_state == ConnectionState.Connected)
        {
            await DisconnectAsync();
        }
        else
        {
            await ConnectAsync();
        }
    }

    private async Task ConnectAsync()
    {
        if (_busy)
        {
            return;
        }

        _busy = true;

        try
        {
            _error = null;
            _exitIp = null;
            _state = ConnectionState.Connecting;
            UpdateUi();

            await _proxy.StartAsync(SelectedCountryCode(), CancellationToken.None);
            await _tunnel.StartAsync(CancellationToken.None);

            _connectedAt = DateTime.UtcNow;
            _lastReceived = 0;
            _lastSent = 0;
            _state = ConnectionState.Connected;
            _ = RefreshExitIpAsync();
        }
        catch (Exception exception)
        {
            await FailAsync($"Connection failed: {exception.Message}");
        }
        finally
        {
            _busy = false;
            UpdateUi();
        }
    }

    private async Task DisconnectAsync()
    {
        if (_busy)
        {
            return;
        }

        _busy = true;

        try
        {
            _state = ConnectionState.Disconnecting;
            UpdateUi();

            await _tunnel.StopAsync();
            await _proxy.StopAsync();

            _exitIp = null;
            _state = ConnectionState.Disconnected;
        }
        catch (Exception exception)
        {
            await FailAsync($"Disconnect failed: {exception.Message}");
        }
        finally
        {
            _busy = false;
            UpdateUi();
        }
    }

    private async Task OnCountryChangedAsync()
    {
        if (_suppressSettingEvents || _countryBox.SelectedItem is not CountryItem item)
        {
            return;
        }

        _settings.CountryCode = item.Code;
        SaveSettings();

        if (_state != ConnectionState.Connected || _busy)
        {
            UpdateUi();
            return;
        }

        _busy = true;

        try
        {
            _state = ConnectionState.Connecting;
            _exitIp = null;
            UpdateUi();

            await _proxy.StartAsync(item.Code, CancellationToken.None);

            _state = ConnectionState.Connected;
            _ = RefreshExitIpAsync();
        }
        catch (Exception exception)
        {
            await FailAsync($"Could not switch location: {exception.Message}");
        }
        finally
        {
            _busy = false;
            UpdateUi();
        }
    }

    private async Task LoadCountriesAsync()
    {
        if (_busy)
        {
            return;
        }

        _refreshButton.Enabled = false;

        try
        {
            IReadOnlyList<UrbanCountry> countries = await Task.Run(
                () => UrbanCatalog.LoadAsync(_environment, CancellationToken.None));

            PopulateCountries(countries);
            _catalogError = null;
        }
        catch (Exception exception)
        {
            HarborLog.Warn($"country lookup failed: {exception.Message}");

            if (_countryBox.Items.Count == 0)
            {
                _countryBox.Items.Add(new CountryItem("auto", "Fastest location"));
                _countryBox.SelectedIndex = 0;
            }

            _catalogError = "Could not load the location list. Press \u21BB to retry.";
        }
        finally
        {
            UpdateUi();
        }
    }

    private void PopulateCountries(IReadOnlyList<UrbanCountry> countries)
    {
        string selected = (_countryBox.SelectedItem as CountryItem)?.Code ?? _settings.CountryCode;

        _suppressSettingEvents = true;
        _countryBox.Items.Clear();
        _countryBox.Items.Add(new CountryItem("auto", "Fastest location"));

        foreach (UrbanCountry country in countries)
        {
            _countryBox.Items.Add(new CountryItem(country.Code, $"{country.Name} ({country.Code})"));
        }

        int index = 0;

        for (int i = 0; i < _countryBox.Items.Count; i++)
        {
            if (_countryBox.Items[i] is CountryItem item && item.Code == selected)
            {
                index = i;
                break;
            }
        }

        _countryBox.SelectedIndex = index;
        _suppressSettingEvents = false;
        _settings.CountryCode = (_countryBox.SelectedItem as CountryItem)?.Code ?? "auto";
    }

    private async Task RefreshExitIpAsync()
    {
        try
        {
            string? ip = await ExitIpProbe.GetExitIpAsync(HarborEnvironment.ProxyPort, CancellationToken.None);

            if (ip is not null)
            {
                _exitIp = ip;
                UpdateUi();
            }
        }
        catch (Exception exception)
        {
            HarborLog.Warn($"exit IP lookup failed: {exception.Message}");
        }
    }

    private async Task FailAsync(string message)
    {
        HarborLog.Error(message);

        try
        {
            await _tunnel.StopAsync();
            await _proxy.StopAsync();
        }
        catch (Exception exception)
        {
            HarborLog.Error($"cleanup after failure failed: {exception.Message}");
        }

        _error = message;
        _exitIp = null;
        _state = ConnectionState.Error;
    }

    private void UpdateStats()
    {
        if (_state != ConnectionState.Connected)
        {
            _downValue.Text = "\u2014";
            _upValue.Text = "\u2014";
            _durationValue.Text = "\u2014";
            return;
        }

        TunnelCounters counters = TunnelCounters.Read(HarborEnvironment.TunnelInterfaceName);

        long received = Math.Max(0, counters.Received - _lastReceived);
        long sent = Math.Max(0, counters.Sent - _lastSent);

        _lastReceived = counters.Received;
        _lastSent = counters.Sent;

        _downValue.Text = FormatRate(received);
        _upValue.Text = FormatRate(sent);
        _durationValue.Text = (DateTime.UtcNow - _connectedAt).ToString(@"hh\:mm\:ss");
    }

    private void UpdateUi()
    {
        bool connected = _state == ConnectionState.Connected;
        bool transitional = _state is ConnectionState.Connecting or ConnectionState.Disconnecting;

        switch (_state)
        {
            case ConnectionState.Connecting:
                SetStatus("Connecting\u2026", "Finding an exit node.", Theme.Warning);
                break;
            case ConnectionState.Connected:
                SetStatus("Connected", DescribeExit(), Theme.Accent);
                break;
            case ConnectionState.Disconnecting:
                SetStatus("Disconnecting\u2026", "Closing the tunnel.", Theme.Warning);
                break;
            case ConnectionState.Error:
                SetStatus("Connection failed", _error ?? "Unknown error.", Theme.Danger);
                break;
            default:
                SetStatus("Disconnected", _catalogError ?? "Your traffic is not protected.", Theme.Muted);
                break;
        }

        _connectButton.Text = _state switch
        {
            ConnectionState.Connected => "Disconnect",
            ConnectionState.Connecting => "Connecting\u2026",
            ConnectionState.Disconnecting => "Disconnecting\u2026",
            _ => "Connect",
        };

        _connectButton.Enabled = !_busy;
        _connectButton.BackColor = connected ? Theme.SurfaceHover : Theme.Accent;
        _connectButton.ForeColor = connected ? Theme.Text : Theme.OnAccent;
        _connectButton.FlatAppearance.MouseOverBackColor = connected ? Theme.Border : Theme.AccentPressed;

        _ipValue.Text = _exitIp ?? "\u2014";
        _serverValue.Text = _proxy.Binding?.Server ?? "\u2014";
        _countryBox.Enabled = !_busy;
        _refreshButton.Enabled = !_busy;
        _trayConnectItem.Text = connected ? "Disconnect" : "Connect";
        _trayConnectItem.Enabled = !_busy;
        _tray.Text = connected ? "Harbor \u2014 connected" : "Harbor";

        if (!transitional && _state != ConnectionState.Connected)
        {
            _downValue.Text = "\u2014";
            _upValue.Text = "\u2014";
            _durationValue.Text = "\u2014";
        }
    }

    private void SetStatus(string status, string detail, Color color)
    {
        _statusDot.Text = "\u25CF";
        _statusDot.ForeColor = color;
        _statusLabel.Text = status;
        _statusLabel.ForeColor = _state == ConnectionState.Error ? Theme.Danger : Theme.Text;
        _statusDetail.Text = detail;
        _statusDetail.ForeColor = _state switch
        {
            ConnectionState.Error => Theme.Danger,
            ConnectionState.Disconnected when _catalogError is not null => Theme.Warning,
            _ => Theme.Muted,
        };
    }

    private string DescribeExit()
    {
        string country = (_countryBox.SelectedItem as CountryItem)?.Name ?? "Fastest location";
        string server = _proxy.Binding?.Server ?? "exit node";
        string endpoint = _proxy.Binding?.Endpoint ?? string.Empty;

        return string.IsNullOrEmpty(endpoint) ? $"{country} \u00B7 {server}" : $"{country} \u00B7 {server} \u00B7 {endpoint}";
    }

    private void OpenCountryDropDown()
    {
        if (!_countryBox.Enabled)
        {
            return;
        }

        _countryBox.Focus();
        _countryBox.DroppedDown = true;
    }

    private string SelectedCountryCode()
    {
        return (_countryBox.SelectedItem as CountryItem)?.Code ?? "auto";
    }

    private void OnStartWithWindowsChanged()
    {
        if (_suppressSettingEvents)
        {
            return;
        }

        bool wanted = _startWithWindows.Checked;
        AutoStartManager.SetEnabled(wanted);
        bool actual = AutoStartManager.IsEnabled();

        if (actual != wanted)
        {
            _suppressSettingEvents = true;
            _startWithWindows.Checked = actual;
            _suppressSettingEvents = false;
        }

        _settings.StartWithWindows = actual;
        SaveSettings();
    }

    private void OnConnectOnLaunchChanged()
    {
        if (_suppressSettingEvents)
        {
            return;
        }

        _settings.ConnectOnLaunch = _connectOnLaunch.Checked;
        SaveSettings();
    }

    private void OnProxyBindingChanged()
    {
        if (IsHandleCreated && !IsDisposed)
        {
            BeginInvoke(UpdateUi);
        }
    }

    private void SaveSettings()
    {
        try
        {
            _settings.Save(_environment.SettingsFile);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            HarborLog.Warn($"could not save settings: {exception.Message}");
        }
    }

    private async Task OnFormClosingAsync(FormClosingEventArgs e)
    {
        if (_exiting)
        {
            return;
        }

        e.Cancel = true;

        if (_settings.CloseToTray && e.CloseReason == CloseReason.UserClosing)
        {
            Hide();

            if (!_balloonShown)
            {
                _balloonShown = true;
                _tray.ShowBalloonTip(
                    2500,
                    "Harbor",
                    "Harbor keeps running here. Right-click the icon to exit.",
                    ToolTipIcon.Info);
            }

            return;
        }

        await ShutdownAsync();
    }

    private async Task ShutdownAsync()
    {
        _exiting = true;
        _tick.Stop();
        _tray.Visible = false;

        try
        {
            await _tunnel.StopAsync();
            await _proxy.StopAsync();
        }
        catch (Exception exception)
        {
            HarborLog.Error($"shutdown cleanup failed: {exception.Message}");
        }

        SaveSettings();
        Close();
    }

    private void RestoreWindow()
    {
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
    }

    private void OpenLogs()
    {
        try
        {
            Process.Start(new ProcessStartInfo(_environment.LogDirectory) { UseShellExecute = true });
        }
        catch (System.ComponentModel.Win32Exception exception)
        {
            HarborLog.Warn($"could not open the log folder: {exception.Message}");
        }
    }

    private NotifyIcon CreateTrayIcon()
    {
        ToolStripMenuItem open = new("Open Harbor", null, (_, _) => RestoreWindow());
        ToolStripMenuItem exit = new("Exit", null, async (_, _) => await ShutdownAsync());

        ContextMenuStrip menu = new();
        menu.Items.AddRange([_trayConnectItem, new ToolStripSeparator(), open, exit]);

        NotifyIcon tray = new()
        {
            Icon = Icon ?? SystemIcons.Shield,
            Text = "Harbor",
            Visible = true,
            ContextMenuStrip = menu,
        };

        tray.DoubleClick += (_, _) => RestoreWindow();

        return tray;
    }

    private Button CreateConnectButton()
    {
        Button button = new()
        {
            Text = "Connect",
            Location = new Point(20, 172),
            Size = new Size(340, 44),
            Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
            FlatStyle = FlatStyle.Flat,
            BackColor = Theme.Accent,
            ForeColor = Theme.OnAccent,
            Font = Theme.ButtonFont,
            Cursor = Cursors.Hand,
            UseVisualStyleBackColor = false,
        };

        button.FlatAppearance.BorderSize = 0;

        return button;
    }

    private Button CreateRefreshButton()
    {
        Button button = new()
        {
            Text = "\u21BB",
            Location = new Point(310, 24),
            Size = new Size(50, 30),
            FlatStyle = FlatStyle.Flat,
            BackColor = Theme.SurfaceHover,
            ForeColor = Theme.Text,
            Font = new Font("Segoe UI", 11F),
            Cursor = Cursors.Hand,
            UseVisualStyleBackColor = false,
        };

        button.FlatAppearance.BorderSize = 0;

        return button;
    }

    private ComboBox CreateCountryBox()
    {
        ComboBox box = new()
        {
            Location = new Point(20, 26),
            Size = new Size(280, 26),
            DropDownStyle = ComboBoxStyle.DropDownList,
            DrawMode = DrawMode.OwnerDrawFixed,
            ItemHeight = 24,
            FlatStyle = FlatStyle.Flat,
            BackColor = Theme.Surface,
            ForeColor = Theme.Text,
            Font = Theme.Body,
        };

        box.DrawItem += DrawCountryItem;
        box.HandleCreated += (_, _) => NativeTheme.ApplyDarkScrollBars(box);

        return box;
    }

    private void DrawCountryItem(object? sender, DrawItemEventArgs e)
    {
        bool selected = (e.State & DrawItemState.Selected) != 0;

        using SolidBrush background = new(selected ? Theme.SurfaceHover : Theme.Surface);
        e.Graphics.FillRectangle(background, e.Bounds);

        if (e.Index >= 0 && e.Index < _countryBox.Items.Count)
        {
            string text = _countryBox.Items[e.Index]?.ToString() ?? string.Empty;
            Rectangle bounds = new(e.Bounds.X + 6, e.Bounds.Y, e.Bounds.Width - 6, e.Bounds.Height);

            TextRenderer.DrawText(
                e.Graphics,
                text,
                Theme.Body,
                bounds,
                Theme.Text,
                TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis);
        }
    }

    private static CheckBox CreateCheckBox(string text, Point location)
    {
        FlatCheckBox checkBox = new()
        {
            Text = text,
            Location = location,
        };

        checkBox.Size = checkBox.GetPreferredSize(Size.Empty);

        return checkBox;
    }

    private static Panel CreateDivider(Point location, int width, int height = 1)
    {
        return new Panel
        {
            Location = location,
            Size = new Size(width, height),
            BackColor = Theme.Border,
        };
    }

    private static Label CreateLabel(string text, Font font, Color color, Point location, int width = 0, int height = 0)
    {
        Label label = new()
        {
            Text = text,
            Font = font,
            ForeColor = color,
            Location = location,
            BackColor = Color.Transparent,
            AutoSize = width == 0,
        };

        if (width > 0)
        {
            label.Size = new Size(width, height);
        }

        return label;
    }

    private static string FormatRate(long bytesPerSecond)
    {
        if (bytesPerSecond < 1024)
        {
            return $"{bytesPerSecond} B/s";
        }

        double kilobytes = bytesPerSecond / 1024d;

        return kilobytes < 1024
            ? $"{kilobytes:0.0} KB/s"
            : $"{kilobytes / 1024d:0.0} MB/s";
    }

    private static Icon LoadAppIcon()
    {
        try
        {
            return Icon.ExtractAssociatedIcon(Application.ExecutablePath) ?? SystemIcons.Shield;
        }
        catch (ArgumentException)
        {
            return SystemIcons.Shield;
        }
    }
}
