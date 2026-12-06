# Harbor

Harbor is a system-wide VPN client for Windows. It routes every socket on the
machine through Urban VPN's proxy network using the API-only engine that ships
in this repository, so it needs no browser extension and no vendor app.

## Layout

| Path | What it is |
|---|---|
| `src/Harbor/Harbor.Client` | WinForms client: location picker, connect/disconnect, tray, throughput, autostart |
| `src/Harbor/Harbor.Core` | Engine supervision, sing-box configuration, settings, exit-IP probe |
| `src/Harbor/engine` | `urban_proxy.py` (local HTTP proxy) and `urban_client.py` (Urban API protocol) |

## How a connection works

1. `urban_proxy.py` registers an anonymous Urban user, picks an exit server and
   listens on `127.0.0.1:8899` as a normal HTTP proxy (CONNECT for TLS).
2. `sing-box` creates a Wintun adapter named `Harbor` with `auto_route` and
   `strict_route`, sends all TCP through that proxy, answers DNS with DoH
   inside the tunnel, rejects UDP/QUIC so applications fall back to TCP, and
   keeps LAN destinations direct.
3. The client starts and stops both processes, shows the exit IP, throughput and
   duration, and can register itself to start at logon.

Nothing outside `src/Harbor` is needed to build or ship Harbor. The rest of the
tree is the upstream Proton VPN Windows app, kept unchanged.

## Build and test

```bash
dotnet test src/Harbor/Harbor.Core.Tests/Harbor.Core.Tests.csproj -c Release
python3 -m unittest -v test_urban.py        # inside src/Harbor/engine

dotnet publish src/Harbor/Harbor.Client/Harbor.Client.csproj \
  -c Release -r win-x64 --self-contained true -o out
```

The published folder still needs the bundled engine: `engine/sing-box.exe`,
`engine/wintun.dll`, `engine/urban_proxy.py`, `engine/urban_client.py` and an
embedded Python runtime in `engine/python`. `.github/workflows/release.yml`
downloads those (pinned by SHA-256), assembles `harbor-win-x64.zip`, runs a
system-wide smoke test on Windows and publishes the release.

Push a `v*` tag to ship.

## Limitations

Harbor tunnels TCP through an HTTP proxy, so UDP (QUIC, some games, voice) and
ICMP are not carried; applications that insist on UDP fail instead of falling
back. Egress is IPv4.

---

# Proton VPN Windows app (upstream)

The original Proton VPN client is still in this tree and builds as before.


Copyright (c) 2023 Proton AG

This repository holds the Proton VPN Windows app.
For a detailed build information see [BUILD](BUILD.md).
For licensing information see [COPYING](COPYING.md).
For contribution policy see [CONTRIBUTING](CONTRIBUTING.md).

## Description

The [Proton VPN](https://protonvpn.com) Windows app is intended for every Proton VPN service user,
paid or free and supports all functionalities available to authenticated users (user signup instead happens on the web site).

You can download the latest stable release, either on [Proton VPN official website](https://protonvpn.com/download) or directly on the [official GitHub repository](https://github.com/ProtonVPN/win-app/releases/latest).

### The application

The app consists of these interacting parts:
- Proton VPN GUI application
- Proton VPN Service
- OpenVPN
- TAP adapter
- Split Tunnel driver

#### GUI application

The Proton VPN GUI app is installed into "C:\Program Files\Proton\VPN\<version>" directory by default. 
The main executable is "ProtonVPN.exe".

Proton VPN GUI app starts Proton VPN Service when launched and stops the service
when closed.

App logs are saved to "%LOCALAPPDATA%\ProtonVPN\Logs" directory.

The Proton VPN build using Debug configuration optionally loads its configuration from file
"ProtonVPN.config" in the app directory. This file is not deployed during install. If the configuration
file doesn't exist or contains not valid values the app tries to save default configuration
used in the app.

To monitor Http traffic of Proton VPN GUI app using Fiddler or another tool, you might need to disable
TLS certificate pinning. To disable TLS certificate pinning the configuration file with empty
"TlsPinningConfig" value should be provided:
```
    ...
    "TlsPinningConfig": {}
    ...
```

#### Proton VPN Service

The Windows service "ProtonVPN Service" is installed into
"C:\Program Files\Proton\VPN\<version>" directory by default. Service
executable is "ProtonVPNService.exe". The service is started and stopped by the Proton VPN
GUI app.

During installation, the service is configured to be started and stopped by the unprivileged
interactive users.

Service executable supports installation and uninstallation of service. Passing "install" on
command line to "ProtonVPNService.exe" installs the service, passing "uninstall" - uninstalls.
This installation method doesn't configure service security settings.

Service is responsible for interaction with OpenVPN, managing Windows firewall and Split Tunnel
driver.

Service logs are saved to "%ALLUSERSPROFILE%\ProtonVPN\Logs" directory.

#### OpenVPN

The Proton VPN uses OpenVPN for maintaining a VPN tunnel. The new OpenVPN process is started on each
connect to a VPN and closed on disconnect. Communication with the OpenVPN process is maintained through
TCP management interface.

OpenVPN is installed into "C:\Program Files\Proton\VPN\<version>\Resources\"
directory by default. The OpenVPN config file is static, it doesn't change for each VPN server.

The OpenVPN is built from official source by applying a patch to support Proton VPN specific
TAP adapter. See [win-openvpn](https://github.com/ProtonVPN/win-openvpn) repository.

#### TAP adapter

TAP adapter "TAP-ProtonVPN Windows Adapter V9" is used by the OpenVPN.

The TAP adapter is built from official source by applying a patch to have Proton VPN specific
name and identification. See [win-tap-adapter](https://github.com/ProtonVPN/win-tap-adapter) repository.

#### Callout driver

The kernel-mode driver "ProtonVPN Callout Driver" is used for redirecting socket bindings when
Split Tunnel is enabled and preventing DNS leak by sending SERVFAIL response packet for DNS
requests which were made from other interfaces than Proton VPN uses.

The driver is installed as a system service. It is started when connecting to VPN and stopped
when disconnecting by Proton VPN Service.

## Folder structure

The main repository folder contains the .NET Visual Studio solution of the
Proton VPN Windows app named ProtonVPN.

### Folder "ci"

Contains continuous integration scripts.

### Folder "packages"

It contains NuGet packages of the ProtonVPN solution.

### Folder "Setup"

This folder contains Advanced Installer setup project files, resources included in the installer,
and built installer files. Subfolders contain:

- "Images" - images for inclusion into the installer.
- "Installers" - built Proton VPN installer files.
- "ProtonVPNTap-SetupFiles" - built TAP adapter installer files. The latest successfully
  built TAP adapter installer file is required to build the Proton VPN installer.
- "SplitTunnel" - SplitTunnel Callout driver for inclusion into the installer.

### Folder "src"

This folder contains Visual Studio solution projects.

### Folder "src\bin"

This folder contains Visual Studio project build output. This folder can be safely
deleted as it's content is recreated by building the solution.

### Folder "src\srp"

This folder contains GIT submodule of [ProtonMail SRP library](https://github.com/ProtonMail/go-srp).

### Folder "test"

This folder contains test projects of the ProtonVPN solution.

## Solution

Proton VPN Windows app is created using C# and C++ programming languages, WPF and MVVM
technologies. The Visual Studio solution consists of a series of projects:
- **ProtonVPN.App** - the main project which builds to Proton VPN GUI app executable.
  It contains startup logic and GUI (view models and views).
- **ProtonVPN.CalloutDriver** - the callout driver written in C++ used for split tunneling and DNS leak protection.
- **ProtonVPN.Common** - the classes shared between projects.
- **ProtonVPN.Core** - the business logic of the application.
- **ProtonVPN.ErrorMessage** - displays an error message when the application cannot be run. Builds to an executable.
- **ProtonVPN.InstallActions** - the C++ actions used by the app installer.
- **ProtonVPN.IpFilter** - the C++ library for configuring Windows firewall filters.
- **ProtonVPN.Native** - the C# wrapper around Windows system libraries.
- **ProtonVPN.NetworkFilter** - the C# wrapper around C++ library for configuring Windows firewall.
- **ProtonVPN.NetworkUtil** - the C++ library for changing network configuration.
- **ProtonVPN.Resource** - contains resources shared between projects.
- **ProtonVPN.Service** - the Windows service which handles VPN, Windows firewall and Split Tunneling.
- **ProtonVPN.Service.Contract** - contains the service contract.
- **ProtonVPN.TapInstaller** - the TAP install action used in the app installer.
- **ProtonVPN.TlsVerify** - the command line utility which verifies the VPN server certificate.
- **ProtonVPN.Update** - the application update module used in the update service.
- **ProtonVPN.UpdateService** - the Windows service which handles the app updates.
- **ProtonVPN.UpdateServiceContract** - contains the update service contract.
- **ProtonVPN.Vpn** - the OpenVPN management module used in the service.

Solution folder "Test" contains test projects.