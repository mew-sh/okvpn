# okvpn

A local **HTTP + SOCKS5 proxy** that routes traffic through free VPN provider proxies. One binary, one local port: point your browser, CLI or app at `127.0.0.1:10780` and traffic exits through the selected provider/region.

Built in Go, reconstructed from browser VPN extensions, with a built-in terminal UI for switching providers and changing settings live.

## Features

- **One local endpoint**: HTTP proxy and SOCKS5 on the same port, auto-detected per connection.
- **14 free providers**: VeePN, Browsec, Urban VPN, 1ClickVPN, Green VPN, 1VPN, Mango, Planet VPN, VPNLY, UVPN, WorkingVPN, Turbo VPN, Zippa and TouchVPN.
- **Auto selection on startup**: probes every provider concurrently (DNS/API, tunnel and TLS) and picks the fastest working one.
- **Live TUI**: change provider, region, listen port or DNS without restarting; start, stop and restart the tunnel; provider/region lists probe connectivity as you open them.
- **Persisted tunnel state**: `state` (`running` or `stopped`) is stored in the config file and restored on startup.
- **Headless mode**: `-no-tui` for servers, scripts and process managers.
- **JSON config**: generated automatically on first run; TUI changes are saved back atomically.
- **Static binaries**: pure Go (`CGO_ENABLED=0`) for Windows, Linux and macOS.

## Download and run

Grab a binary from [GitHub Releases](https://github.com/mew-sh/okvpn/releases) or build from source.

| Platform | Binary |
|---|---|
| Windows x64 | `okvpn-windows-amd64.exe` |
| Linux x64 | `okvpn-linux-amd64` |
| Linux arm64 | `okvpn-linux-arm64` |
| macOS Intel | `okvpn-darwin-amd64` |
| macOS Apple Silicon | `okvpn-darwin-arm64` |

### First run

Run the binary with no config. It creates `config.json` next to the executable with defaults (`127.0.0.1:10780`, provider `auto`, region `optimal`, system DNS) and exits.

```powershell
# Windows
.\okvpn-windows-amd64.exe
```

```bash
# Linux / macOS
chmod +x okvpn-linux-amd64
./okvpn-linux-amd64
```

Edit `config.json` if needed, then run again. The next start probes all providers automatically and listens on the configured address.

### Run with a specific config

```bash
./okvpn-linux-amd64 -config config.json
./okvpn-linux-amd64 -config my-config.json
./okvpn-linux-amd64 -no-tui -provider vpnly -region nl
```

`-config` accepts any JSON path and disables the first-run template bootstrap (the file must exist). Without `-config`, lookup order is `./config.json`, then `<exe dir>/config.json`.

### Use the proxy

Default listen address: `127.0.0.1:10780`.

```bash
# HTTP
curl -x http://127.0.0.1:10780 https://api.ipify.org

# SOCKS5 (remote DNS)
curl --socks5-hostname 127.0.0.1:10780 https://api.ipify.org
```

Give the port to any app that supports an HTTP or SOCKS5 proxy.

## TUI

Run without `-no-tui` to open the interactive UI:

```text
okvpn v0.1.abcdef  free  ● listening
target  veepn/nl    listen  127.0.0.1:10780    dns  system
────────────────────────────────────────────────────────────
 [1] location      pick provider, then region (checks connectivity live)
 [2] listen addr   change local port (HTTP + SOCKS5)
 [3] DNS           custom resolver (empty = system)
 [4] quick switch  type <provider>/<region>
 [5] check         probe all providers
 [s] stop tunnel   close listener and active connections
 [r] restart tunnel stop, reconnect and start listener again
 [q] quit
```

| Key | Action |
|---|---|
| `1` | Choose provider, then region. Provider and region lists probe live (`OK` + latency / `FAIL` + reason). Type to filter, `↑/↓` to move, `Enter` to apply, `Esc` to go back, `r` / `Ctrl+R` to re-check. |
| `2` | Change listen address. A port-only value like `1080` becomes `127.0.0.1:1080`. The new port is bound before the old listener is closed. |
| `3` | Set a custom DNS resolver IP (for example `1.1.1.1`). Empty input restores system DNS. |
| `4` | Quick switch: type `provider/region`, for example `urban/us` or `veepn/sg`. |
| `5` | Probe every provider and show the result table. `Enter` switches to the highlighted provider. |
| `s` | Start or stop the tunnel. Stopping closes the listener and all active client connections; starting binds the configured listener again. |
| `r` | Restart the tunnel: close the listener and active connections, then bind and start accepting again. |
| `q` / `Ctrl+C` | Quit and close the listener and live connections. |

Provider, region, listen address, DNS and tunnel state changes are written back to the active config file. Target changes are atomic: the new upstream is fetched first; if it fails, the current target stays active. In-flight connections finish on the old upstream; new connections use the new one.

## Configuration

Default config generated on first run:

```json
{
  "listen": "127.0.0.1:10780",
  "dns": "",
  "state": "running",
  "provider": "auto",
  "region": "optimal",
  "token": ""
}
```

| Field | Description |
|---|---|
| `listen` | Local HTTP + SOCKS5 bind address. Keep it on `127.0.0.1` unless you need LAN access — the local listener has no authentication. |
| `dns` | Optional resolver IP used for dialing upstream provider hosts (`1.1.1.1`, `8.8.8.8`, ...). Empty means system DNS. Plain UDP/53, single resolver. |
| `state` | Tunnel state: `running` (start listener on launch) or `stopped` (launch without binding; TUI starts with `s`, headless waits for a signal). Missing or empty defaults to `running`. |
| `provider` | `auto`, a provider name, or `<provider>/<region>`. `auto` probes all providers and picks the fastest working one. |
| `region` | `optimal`, `list`, or a region code such as `nl`, `sg`, `us-va`. `optimal` uses the provider's default region. |
| `token` | Optional VeePN premium magic token. Leave empty for free tier. |

Optional static provider data can also live in the config (`1vpn`, `browsec`, `planet`, `turbo`, `vpnly`). The generated template includes defaults for these; providers that fetch their server lists dynamically do not require them.

`urban` and `1click` sections are added automatically at runtime to cache anonymous tokens and cooldown state. Delete those sections to force a fresh registration. Unknown JSON fields are preserved when the TUI updates the file.

## CLI reference

```text
okvpn [flags]
```

| Flag | Description |
|---|---|
| `-config <file>` | JSON config path. Disables first-run template creation; file must exist. |
| `-listen <addr>` | Local listen address, for example `127.0.0.1:1080`. |
| `-dns <ip>` | Custom DNS resolver IP. |
| `-provider <p[/r]>` | `auto`, a provider name, or `<provider>/<region>`. |
| `-region <r>` | Region code, `optimal`, `list`, or `<provider>/<region>`. |
| `-token <magic>` | VeePN premium magic token. |
| `-check` | Probe every provider concurrently, print an `OK`/`FAIL` table with latency, then exit. |
| `-no-tui` | Headless mode; runs until SIGINT/SIGTERM. |
| `-version` | Print the build version (`okvpn v0.1.<hash6>`) and exit. |
| `-h` | Show all flags. |

Examples:

```bash
okvpn -check
okvpn -provider auto
okvpn -provider urban/us
okvpn -region veepn/sg
okvpn -provider uvpn -region list
okvpn -config config.json -no-tui
```

## Providers

All providers use their free tier unless noted. Providers without required config data fetch their server lists at runtime.

| Provider | Protocol | Notes | Config data |
|---|---|---|---|
| `veepn` | HTTPS proxy | Anonymous session API; supports premium `token`. | optional |
| `browsec` | HTTPS proxy | Live server list; no auth. | optional fallback |
| `urban` | HTTP proxy | Anonymous registration; token/cooldown cached in config. | optional |
| `1click` | HTTP proxy | Same anonymous registration API as Urban; token/cooldown cached. | optional |
| `green` | HTTP proxy | `green-vpn.app` API; runtime credentials. | no |
| `1vpn` | HTTP proxy | Fixed host list. | **required** (`1vpn`) |
| `mango` | HTTPS proxy | Public server list. | no |
| `planet` | HTTP proxy | Free pools from `api.freevpnplanet.com`; `auto` pool available. | optional pools (`planet`) |
| `vpnly` | HTTPS proxy | Fixed free hubs (`freeruproxy.ink`); template has NL/US. | **required** (`vpnly`) |
| `uvpn` | HTTPS proxy | Fake anonymous user session → free locations → PAC proxy. | no |
| `workingvpn` | HTTPS proxy | Server list from `/api/extension/servers`. | no |
| `turbo` | HTTPS proxy | Live webext serverlist API. | optional fallback (`turbo`) |
| `zippa` | HTTP proxy | Anonymous session → Bearer token + proxy credentials. | no |
| `touchvpn` | HTTP proxy | Firebase anonymous → pango-cloud session → credentials. | no |

Free provider endpoints are reverse-engineered from browser extensions and can change or disappear at any time. If one fails, open the TUI location list, run `-check`, or choose another provider/region.

## How it works

- The local server detects SOCKS5 (`0x05` greeting), HTTP `CONNECT`, and plain absolute-URI HTTP on the same listener. There is no local authentication.
- Outbound requests are tunnelled through the selected provider's upstream HTTP proxy with per-upstream credentials.
- Upstream connections are pooled/warmed so TLS handshakes are amortized across requests.
- On `407`/`401` or expired credentials, the upstream refreshes provider credentials and retries once.
- Failing upstreams are skipped for a short TTL; accept errors do not kill the listener.
- Each run uses a fresh random device ID for providers that expect one.
- Logs are written to `okvpn.log` next to the executable; the TUI shows the latest lines in its log panel.

## Build from source

Requires Go **1.25.5** or newer.

```bash
git clone https://github.com/mew-sh/okvpn.git
cd okvpn

go vet ./...
go test ./...
go run . -config config.json
```

Static cross-compilation:

```bash
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/okvpn-windows-amd64.exe .
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/okvpn-linux-amd64 .
CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/okvpn-linux-arm64 .
CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/okvpn-darwin-amd64 .
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/okvpn-darwin-arm64 .
```

### GitHub Actions and releases

- `.github/workflows/ci.yml` runs `go vet`, `go test` and cross-compiles all targets on pushes to `main` and pull requests.
- `.github/workflows/release.yml` runs on tags matching `v*` (or manually via **Actions → Release → Run workflow**). It builds all binaries with the tag injected as `-X main.version=<tag>`, generates `SHA256SUMS` and publishes a GitHub Release with the binaries and checksums.

Create a release. Version format is `v0.<release-int>.<commit-hash6>`:

```bash
git tag v0.1.<commit-hash6>
git push origin v0.1.<commit-hash6>
```

## Limitations

- HTTP/SOCKS5 proxy only; no WireGuard or OpenVPN handshake is implemented locally.
- Auto-selection probes each provider's default region, not every region.
- Custom DNS resolves upstream provider hostnames only; destination hostnames in `CONNECT` are resolved by the upstream provider.
- Free provider APIs are unofficial and may break; the TUI check exists to identify working providers.
- Turbo proxy TLS certificates can be expired; verification is skipped only for those upstream proxy connections.
- `state: "stopped"` in headless mode keeps the process alive without opening a listener until SIGINT/SIGTERM.
- The local listener has no auth — do not bind it to a public interface.
- Use this software only where permitted by the applicable provider terms and local law.

## License

[MIT](LICENSE)
