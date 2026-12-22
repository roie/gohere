# gohere

Tiny local dev URL launcher for `.localhost` projects.

```text
https://myproject.localhost
```

Run `gohere` inside a package project, workspace root, or static folder. It starts or serves the project on a hidden local port, routes a clean `.localhost` hostname to it, and prints the URL.

No script edits. No port memorization. No repo config.

## Install

Global install is recommended:

```bash
npm i -g gohere
```

Or install the Go CLI directly:

```bash
go install github.com/roie/gohere/cmd/gohere@latest
```

### Windows with WSL2

Install the npm package in WSL and run `gohere` normally. You do not need to install the npm package again in PowerShell. The WSL package includes a version-matched Windows companion that installs or reuses one Windows router for the current Windows user.

Initial WSL setup stays in the same WSL shell. It may request `sudo` once to allow the loopback edge to use ports 80/443 and to trust the Windows router's public CA certificate in Linux. Windows also shows its standard one-time security confirmation before trusting `gohere local development CA`; approve only that certificate. It does not add a Windows firewall rule, copy the Windows admin token into WSL, or start a second WSL router.

Mirrored networking uses the verified Windows loopback router directly. Separate-loopback/NAT networking uses a loopback-only WSL edge over a persistent Windows stdio helper. Windows still owns the router, routes, admin token, and CA private key; WSL owns only its Linux project processes and edge.

A WSL binary installed with `go install` can reuse a compatible `gohere.exe` already available on the Windows `PATH`, but it cannot bootstrap Windows by downloading another binary. Use the npm distribution for WSL-first installation.

## Upgrade notes

If you use `GOHERE_<NAME>_TARGET` in v0.11.0, switch to `GOHERE_<NAME>_URL` before upgrading. For example, use `GOHERE_API_URL` instead of `GOHERE_API_TARGET` to call the API through gohere.

Gohere no longer sets `GOHERE_<NAME>_TARGET` because the server can choose IPv4 or IPv6 after the child processes start. If you need the direct upstream address, run `gohere list --json` after the route is ready and read its `target` field. The port alone does not identify the address.

## Quick start

`gohere` supports package projects, workspace roots, and static files.

Run the default command:

```bash
gohere
```

In a package project, this runs the nearest `package.json` `dev` script. In a workspace root with child packages that have `dev` scripts, this starts each matching package and gives each package its own route:

```text
gohere web    -> https://web.myrepo.localhost
gohere worker -> https://worker.myrepo.localhost
```

If workspace metadata exists but no child package has a `dev` script, `gohere` falls back to the current package's `dev` script. If the current package has no `dev` script and the folder has `index.html`, `gohere` serves the folder as a static site. If you name a missing script explicitly, even with `gohere dev`, gohere reports an error.

Run a named package script:

```bash
gohere dev:web
```

For package scripts, gohere sets the port automatically for Vite, SvelteKit, Astro, Vite+, Next.js, Nuxt, and Wrangler. It also supports Angular CLI (`ng serve`), webpack-dev-server, Parcel, Vue CLI, Rsbuild, and Rspack.

Running the same server command again can reuse its route. If the same project already uses the hostname for a different script, command, or incompatible port, gohere reports a conflict instead of sharing or replacing that server. Stop the existing route with `gohere stop <host>` first. This also applies to routes from older versions that lack launch identity.

Run multiple server scripts:

```bash
gohere dev:web dev:api
```

Planned external servers receive `HOST`, `PORT`, and `GOHERE_URL` before startup. `GOHERE_URL` is the current service's final collision-safe public URL.

When one run starts multiple services, every new child receives the same service map, including its own entry:

```text
GOHERE_WEB_URL=https://web.myrepo.localhost
GOHERE_WEB_PORT=48101

GOHERE_API_URL=https://api.myrepo.localhost
GOHERE_API_PORT=48102
```

Use `GOHERE_<NAME>_URL` for application configuration. `GOHERE_<NAME>_PORT` is the reserved port for each service, whether newly launched or reused. For exact upstream addresses after activation, use `gohere list --json`.

Static folders and files launch no external child, so they receive no runtime environment. Explicit task-like scripts such as `build`, `lint`, and `test`, plus raw commands without routing options, start lazily without router setup or a guessed `GOHERE_URL`. These commands stream their output to stderr and can run without a server until they finish or you stop them. If a command later starts a server, gohere checks that the command owns the listener, registers the route, and prints the URL. The child's environment stays the same.

Run any current package script exactly as written by naming it explicitly:

```bash
gohere dev
gohere build
gohere preview
```

Run an explicit filesystem target:

```bash
gohere ./dist
gohere ./apps/web
```

Auto-refresh static pages while editing:

```bash
gohere --live
```

Run a raw command:

```bash
gohere -- npm run dev
```

Use a custom `.localhost` name for this run:

```bash
gohere --as api
```

Route to a known target port:

```bash
gohere :5173 -- npm run dev
```

Connect to an existing server:

```bash
gohere +5173
```

Use `--http` when a route must stay on HTTP. It makes HTTP the advertised and canonical scheme for that route and disables automatic HTTP upgrading; the shared HTTPS listener remains available.

Use a custom port flag for tools that do not use `--port`:

```bash
gohere --port-flag --local-port dev
```

Open the project URL in your browser:

```bash
gohere --open
```

With `--open`, gohere opens each final `.localhost` URL in the OS default browser after route registration. It disables competing browser launches with `--no-open` for recognized Vite, SvelteKit, Astro, Vite+, webpack-dev-server, Rspack, and Rsbuild commands. Without `--open`, framework browser behavior stays unchanged.

Other frameworks and commands hidden behind wrappers are not coordinated. Custom scripts or plugins that launch a browser independently can still open extra tabs.

### Share on your local network

Expose one project to devices on the same trusted Wi-Fi network:

```bash
gohere --share=lan
```

Gohere keeps the normal `.localhost` URL and adds a private HTTPS `.local` URL:

```text
gohere → https://myapp.localhost
lan    → https://myapp.local
```

LAN sharing selects one safe private IPv4 interface and fails closed on ambiguous, virtual, VPN, unsafe, or Windows Public-profile networks. Only the selected active route is exposed; unrelated `.localhost` routes and the admin API remain loopback-only. Multi-project LAN sharing is not supported in one command.

The terminal also shows a setup URL and QR for devices that do not yet trust the gohere installation CA. The QR opens a device-specific setup page. Verify the displayed fingerprint before installing the certificate, and only install it on devices you control.

On iOS:

1. Open the setup URL in Safari. Chrome's secure-connections setting may upgrade and block the initial HTTP bootstrap URL.
2. Install the downloaded profile under **Settings → General → VPN & Device Management**.
3. Enable the CA under **Settings → General → About → Certificate Trust Settings**.

On Android, download the root certificate, search Settings for **Install a certificate**, and install it as a CA certificate. Exact Settings names vary by manufacturer.

After one-time trust setup, scan the QR again or open the persistent LAN URL. Short-lived LAN leaf certificates are held in memory and rotate automatically. When sharing is configured, `gohere list` adds a `share` column: `lan: <URL>` means LAN sharing is active, `lan: unavailable` means it is configured but unusable, and `—` means it is not configured for that route. The column is hidden when no listed route has sharing configured. Setup tokens, QR data, fingerprints, firewall state, and internal lifecycle state are never displayed.

If the server or network becomes unavailable, gohere keeps the LAN sharing settings but stops advertising the route. Sharing can resume when the network is eligible, the server responds, and gohere can confirm route ownership. Stopping the route removes its share. A new route with the same name needs its own `--share=lan` request.

To share a static site that is already running locally, stop it with `gohere stop <host>` and restart it with `--share=lan`. The built-in static server has no separate child process that gohere can check before sharing it.

Windows LAN sharing requires the selected network profile to be Private. The first share may show a Windows Firewall approval prompt. In WSL, the Windows gohere authority owns the LAN listeners, certificate, mDNS responder, and firewall rules.

Devices find `.local` names with multicast DNS. Some Wi-Fi boosters, extenders, and mesh systems delay multicast by several seconds. iOS keeps asking, so the first open can be slow. Android asks once and waits two seconds. When the answer is late, Android asks the regular DNS server, gets "not found", and keeps showing `DNS_PROBE_POSSIBLE` or `ERR_NAME_NOT_RESOLVED` for that name until its DNS cache expires, which can take hours. Reconnecting the phone to Wi-Fi clears that cache. Connecting the phone and computer to the same access point avoids the delay.

For static folders, `gohere` serves `index.html`. Files are served only from inside the static folder; symlinks that point outside it are not followed. You can also open a specific file, for example `gohere about.html`, which routes to `https://myproject.localhost/about.html`.

CSS, images, and scripts are served normally.

## Examples

```text
myproject      -> https://myproject.localhost
@scope/web     -> https://web.localhost
./apps/web     -> https://web.repo.localhost
./dist         -> https://dist.localhost
about.html     -> https://myproject.localhost/about.html
```

## Route management

```bash
gohere list
gohere list --verbose
gohere list --json
gohere stop
gohere stop web
gohere stop --all
gohere prune
gohere doctor
gohere service stop
gohere uninstall
```

`gohere list --verbose` begins with the same summary table, then shows per-route working directory, mode, source, owner, PID, and start time in indented detail blocks. Missing metadata is displayed as `—`.

`gohere list --json` returns the same route snapshot in a stable machine-readable format, including route `id`, `generation`, lifecycle `state`, service, preferred public URL, exact target, and parsed port.

`gohere stop` stops routes for the current folder. `gohere stop <target>` stops a listed route by host, short host label, route name, or project name. `gohere stop --all` stops safely controllable routes and skips unverified live routes.

Route status can be `starting`, `ready`, `dead`, or `unknown`. `prune` removes routes that are confidently dead or whose reservation/lease has expired.

## Service And Uninstall

Stop the background service without removing gohere:

```bash
gohere service stop
```

Clean up the copied service binary before removing the npm package:

```bash
gohere uninstall
npm uninstall -g gohere
```

`gohere service stop` reports success only after the router process has exited. Gohere checks that the recorded PID still belongs to the installed gohere binary before it stops it.

`gohere uninstall` first stops the router the same way. If gohere cannot confirm that the router stopped, uninstall removes nothing and explains what to check. It then removes the local service install and asks before deleting routes, logs, and token state.

In WSL, `gohere uninstall` removes the WSL edge and certificate trust, and asks before removing the shared Windows router. The Windows router is kept while it still has routes. If the Linux trust store fails to refresh, run `gohere uninstall` again. The retry uses the saved certificate information even if the first attempt already removed the certificate file.

## How it works

`gohere` runs one local service on HTTP port `80` and HTTPS port `443`.

HTTP requests to HTTPS routes receive a temporary upgrade. Cross-origin requests that require preflight must target `https://` directly, and WebSocket clients must target `wss://` directly.

Each project gets a hidden local port. The service maps the clean `.localhost` hostname to that port using the request `Host` header.

First-time setup installs the local service in `~/.gohere/`, installs a local trusted certificate authority, and starts the service in the background. After that, `gohere` only starts your project and registers its route.

The service only serves local machine traffic. On macOS, its listeners reject non-loopback connections before requests reach the router.

Route traffic always connects directly to the route's target. `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` do not apply to it.

HTTPS certificates are issued only for active routes and are kept in memory.

Node.js processes started by `gohere` trust the local certificate authority through `NODE_EXTRA_CA_CERTS`, unless you already set it.

State is stored in:

```text
~/.gohere/
```

Linux may ask for one-time permission to bind local ports and trust the local certificate authority.

When used from WSL2, `gohere` installs or reuses the current user's Windows authority automatically. Normal setup and recovery do not require switching to PowerShell.

## Platform support

- Linux / WSL
- Windows
- macOS (experimental)

The npm package includes x64 and arm64 binaries for these platforms.

## Limits

- `.localhost` only
- HTTPS uses a local trusted certificate authority
- HTTP remains available with `--http`
- LAN sharing only with `--share=lan`, one project per command
- no custom TLDs
- no project config files
- no browser auto-open by default
- WSL1 is not supported
- if `gohere` is killed without a chance to clean up, its route can keep serving the dev server for up to 90 seconds before it returns `503`
- the first WSL2 release permits one active integrated distribution/Linux user per Windows authority

## License

Apache-2.0
