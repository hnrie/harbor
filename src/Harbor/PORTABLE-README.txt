Harbor - system-wide VPN client for Windows
===========================================

1. Extract this whole folder somewhere permanent, for example
   C:\Program Files\Harbor  (do not run it from inside the .zip).
2. Run Harbor.exe and accept the administrator prompt. Harbor needs it to
   create the tunnel adapter.
3. Pick a location (or keep "Fastest location") and press Connect.

While Harbor is connected, every TCP connection on the machine leaves through
the selected Urban exit node. DNS is resolved inside the tunnel, and local
network traffic stays direct. QUIC/UDP is blocked so applications fall back to
TCP.

The window can be closed: Harbor keeps running in the notification area.
Right-click the tray icon to connect, disconnect or exit.

Start with Windows registers a logon task ("Harbor") so the client can start
without an extra prompt. Remove it by unchecking the option.

Logs: %LOCALAPPDATA%\Harbor\logs
Settings: %LOCALAPPDATA%\Harbor\settings.json

Files
-----
Harbor.exe            client
engine\urban_proxy.py local HTTP proxy, talks to the Urban API
engine\urban_client.py protocol client used by the proxy
engine\sing-box.exe   userspace TCP/IP stack + TUN front-end
engine\wintun.dll     virtual network adapter driver
engine\python\        embedded Python runtime
licenses\             licenses of every bundled component

Limitations
-----------
Harbor tunnels TCP through an HTTP proxy, so it cannot carry UDP (QUIC,
some games and voice calls) or ICMP (ping). Applications that insist on UDP
will report a connection error instead of falling back.

Harbor is not affiliated with Urban VPN. Use it only where you are allowed to.
