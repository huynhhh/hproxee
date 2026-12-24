<div align="center">
  <img src="assets/store-listing-300.png" width="96" alt="hproxee logo">
  <h1>hproxee</h1>
  <p><b>A rule-based proxy client for Windows, written in Rust.</b><br>
  Send any program through a SOCKS or HTTP proxy, even if it has no proxy settings.</p>
  <p>English | <a href="README.vi.md">Tiếng Việt</a></p>
  <img src="assets/screenshot.png" width="800" alt="The rules tab of hproxee">
</div>

## Features

- **Rules by program, host and port.** Each connection goes direct, through a proxy, through a chain, or is blocked.
- **Proxy types:** SOCKS4, SOCKS4A, SOCKS5, HTTPS (CONNECT) and plain HTTP, with user name and password.
- **Proxy chains:** several proxies in a row, automatic failover, or load balancing.
- **DNS through the proxy**, so host names are not looked up from your PC.
- **Live view** of connections, traffic and errors, plus a step-by-step proxy test.
- **Local proxy mode:** a SOCKS/HTTP proxy on 127.0.0.1 that follows the same rules and needs no administrator rights.
- **Stays out of the way:** close the window and it keeps running next to the clock.
- **Starts with Windows** if you turn it on, with no administrator prompt at each sign-in.
- **No silent leaks:** when a proxy fails, the connection fails. It never falls back to a direct connection unless you allow it.

## Install

Download the `.msi` from [Releases](https://github.com/huynhhh/hproxee/releases). It needs 64-bit Windows 10 or 11 and nothing else: no .NET, no Visual C++ package.

The installer is not code-signed yet, so Windows SmartScreen shows a warning. If you prefer, [build it yourself](#build-from-source).

## Quick start

1. **Proxies** tab: add your proxy and press **Check**.
2. **Rules** tab: add a rule, for example applications `chrome.exe` with your proxy as the action. Everything else connects directly by default.
3. Press **Start as administrator**, then **Start** in the new window.
4. Restart the program you want to redirect. Connections that were already open are not moved.

Closing the window keeps hproxee running next to the clock. To end it, right-click the icon there and choose **Exit**.

To start hproxee with Windows, open it as administrator and turn that on in **Settings**.

There is also a command line version. Run `hproxee-cli` to see its commands.

## How it works

```
program ──> Windows ──> WinDivert driver ──> hproxee (rules) ──┬──> proxy or chain ──> internet
                                                               ├──> direct
                                                               └──> blocked
```

hproxee catches each new outgoing TCP connection, finds the program that owns it, and applies the first rule that matches.

All of hproxee's own code is Rust: the interface ([egui](https://github.com/emilk/egui)), the packet handling, the proxy protocols and the async networking ([Tokio](https://tokio.rs)). The one part that is not is [WinDivert](https://github.com/basil00/WinDivert), because Windows only lets a signed kernel driver redirect the traffic of other programs.

## Is it safe?

A program that asks for administrator rights and redirects traffic deserves that question.

- **Why administrator?** Only to load the driver and add one firewall rule. Local proxy mode does not need it.
- **What does it send home?** Nothing. There are no accounts, no analytics and no update checks.
- **Where are my passwords?** In your profile file, encrypted by Windows for your user account.
- **Why might my antivirus complain?** WinDivert can be used by any program, including bad ones, so some antivirus tools flag it. Some game anti-cheat systems block it too.

Your proxy server can still see where you connect. hproxee does not encrypt traffic by itself.

## When not to use it

- **You need UDP through the proxy** (most games, voice calls). Only TCP is redirected. QUIC is blocked for proxied programs so that browsers switch to TCP.
- **Your proxy needs NTLM or Kerberos login.** These are not supported.
- **You need it to run as a Windows service**, before anyone signs in. Not yet.
- **You use Linux or macOS.** It is Windows only.

## Good to know

- Traffic to a proxy uses IPv4 only by default, because many proxies and SSH tunnels cannot reach IPv6. You can change this in **Settings**.
- With DNS through the proxy turned on, programs receive placeholder addresses (`198.18.x.x`). UDP programs that look up names will not work in this mode.
- Do not run it together with another program that redirects traffic, such as Proxifier.

## Build from source

You need [Rust](https://rustup.rs) and the Visual Studio C++ build tools with the Windows SDK.

```powershell
git clone https://github.com/huynhhh/hproxee
cd hproxee
powershell -ExecutionPolicy Bypass -File .\build.ps1   # programs go to .\dist
cargo test                                             # needs no administrator rights
```

`installer\build-installers.ps1` builds the MSI and the Microsoft Store package.

## Authors

Made by Huỳnh Hải Huỳnh and Claude. Found a bug or have an idea? [Open an issue](https://github.com/huynhhh/hproxee/issues).

## License

hproxee is free and open source under the [MIT License](LICENSE). You may use, change and share it, including at work.

### Third-party software

WinDivert 2.2.2 by basil00 is included unmodified under the LGPLv3 or GPLv2 ([license](vendor/windivert/LICENSE), [source](https://github.com/basil00/WinDivert/tree/v2.2.2)).

The licenses of the Rust packages are in `THIRD-PARTY-LICENSES.txt`, next to the installed program.

hproxee is not affiliated with Proxifier or its owners.
