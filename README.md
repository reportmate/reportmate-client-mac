# ReportMate macOS Client

Native macOS endpoint agent for ReportMate. It collects device telemetry —
hardware, system, security, network, identity, applications, managed installs,
MDM state and peripherals — and POSTs it to the ReportMate API as a JSON
payload.

Written in Swift (Swift tools 6.0, `.macOS(.v14)`) and built with Swift Package
Manager. Data comes from osquery and the macadmins osquery extension where a
table exists, and from shell tools such as `system_profiler`, `ioreg`, `dscl`
and `profiles` where it does not.

The package ships one executable, `managedreportsrunner`, inside
`Managed Reports Runner.app`. Its arguments choose what it does: with none it
opens the settings, run and log window, `--helper` serves the privileged XPC
helper, `--appusage` runs the application usage watcher, `--register-daemons`
and `--unregister-daemons` manage the LaunchDaemons, and anything else is the
collector.

Development guide: [wiki](wiki/README.md). User documentation is in the
[GitHub wiki](https://github.com/reportmate/reportmate-client-mac/wiki), which is published from the
[`wiki/`](wiki) folder. Change a page there by pull request; edits made directly
on the wiki are overwritten.

## Install

Requirements: macOS 14 or later on Apple silicon.

Each release publishes two packages, each with its SHA-256:

- `ReportMate-<version>-signed.pkg` is signed with a Developer ID, notarized and
  stapled. Install this one.
- `ReportMate-<version>.pkg` is unsigned, for pipelines that sign and notarize
  with their own Developer ID.

Releases up to `2026.12.09.1604` carry only the unsigned package.

```bash
sudo installer -pkg ReportMate-<version>-signed.pkg -target /
```

The postinstall:

- installs osquery 5.21.0 from the upstream GitHub release when the Mac has no
  osquery
- registers the LaunchDaemons inside the app bundle with `SMAppService`
- adds the Munki postflight hook when `/usr/local/munki` exists; a postflight that
  already runs `postflight.d/` itself is left in place
- writes preference defaults for keys that are not already set
- starts a `--hello` check-in followed by one full collection

Deploy a managed login items (service management) profile for
`com.github.reportmate` before installing. A daemon that is waiting for approval
in Login Items does not run, and the install reports an error.

## Configure

The preference domain is `com.github.reportmate`. Sources are merged in this
order, each one winning over those before it:

1. Embedded defaults
2. `~/Library/Managed Reports/reportmate.plist` (root's home, since the collector runs as root)
3. `REPORTMATE_*` environment variables
4. `/Library/Preferences/com.github.reportmate.plist`
5. A configuration profile
6. `--api-url`, `--device-id` and `--storage-mode`

At minimum the agent needs an API URL.

```bash
sudo defaults write /Library/Preferences/com.github.reportmate ApiUrl "https://reportmate.example.com"
```

A configuration profile in the same domain can set any of these keys, and the
window shows a profile-set value as read-only:

`ApiUrl`, `DeviceId`, `Passphrase`, `ApiKey`, `CollectionInterval`, `LogLevel`,
`EnabledModules`, `OsqueryPath`, `OsqueryExtensionPath`, `ExtensionEnabled`,
`NetworkQualityEnabled`, `Timeout`, `CompressPayload`, `DeviceIdentity`,
`MaxRetryAttempts`, `QueryTimeoutSeconds`, `ExtensionQueryTimeoutSeconds`,
`ModuleTimeoutSeconds`, `StorageMode`

Two of them are stored but change nothing in a collection: `CollectionInterval`
(the LaunchDaemons set the schedule) and `LogLevel` (`-v` sets verbosity).
Server certificates are always validated.

`EnabledModules` limits every run, including a scheduled job or a manual command
that names its modules; a module left out is not collected or sent. Unset means
all modules.

`NetworkQualityEnabled` (boolean, default `true`) runs the bandwidth test,
`networkQuality`, with the network module. Set it to `false` to stop that traffic.

`DeviceIdentity` signs each report so the server can tell which device sent it. A report that cannot be signed is still sent, labelled so the server can show it, and a key file somebody else could have planted is moved aside and replaced, which is reported until the server answers that it recorded it (a server with signing off does not). A key file that cannot be read is left alone.
Unset or `off` (the default) adds nothing. `key` uses a key the client makes for
itself (`/Library/Managed Reports/device-identity.key`, readable by root only).
Any other value is the common name of a certificate issuer: the client signs with
the newest valid certificate from that CA in the keychain whose key it may use
without a prompt, and sends its own key alongside so it can fall back to it if the
certificate goes away. Only the service (root) can read the key, so a manual run
as an ordinary user sends unsigned. Which value to use, and the server settings,
are in the API's `wiki/Device-Credentials.md`.

With the Intune agent's certificate (`Microsoft Intune MDM Agent CA`) note that
Microsoft does not document or support other software using it. An agent update
can change or remove it, and any local user of that Mac may be able to use it.

`ModuleTimeoutSeconds` is how long one module may run. A module over its budget
has the processes it started ended, is left out of the report and is logged; the
other modules still report. When unset, the budget is 3600 seconds for
`hardware`, 1800 for `applications`, `security` and `system`, and 900 for the
rest. A value you set applies to every module, so allow for the slowest one.

The environment can set `REPORTMATE_API_URL`, `REPORTMATE_DEVICE_ID`,
`REPORTMATE_COLLECTION_INTERVAL`, `REPORTMATE_LOG_LEVEL`,
`REPORTMATE_QUERY_TIMEOUT`, `REPORTMATE_EXTENSION_QUERY_TIMEOUT` and
`REPORTMATE_MODULE_TIMEOUT`. The passphrase and API key are never read from the
environment.

## Run

The collector is flag-based; there are no subcommands. It must run as root; any
other user gets `ERROR: You must run this as root!`. Running the executable with
no arguments opens the window instead of collecting.

Collect every module in `EnabledModules` and transmit:

```bash
sudo managedreportsrunner -v
```

Run only some modules:

```bash
sudo managedreportsrunner --run-modules security,network -vv
```

| Flag | Effect |
|---|---|
| `-v`, `--verbose` | Raise verbosity; repeatable up to `-vvv` |
| `--collect-only` | Collect and cache, do not transmit |
| `--transmit-only` | Do not collect; re-send the newest cached payload |
| `--hello` | Send the device identity with no module data, then exit |
| `--run-module <name>` | Run exactly one module |
| `--run-modules <a,b,c>` | Run a comma-separated list, in the order given |
| `--device-id <id>` | Override `DeviceId` |
| `--api-url <url>` | Override `ApiUrl` |
| `--storage-mode <mode>` | Override `StorageMode`: `quick`, `deep` or `auto` |
| `--random-delay <seconds>` | Wait a random time, up to this many seconds, before starting |
| `--force` | Accepted and echoed in the run header; no other effect |
| `--test`, `--info`, `--build` | Stubs: each prints one line and exits |
| `--version`, `--help` | Build version; usage |

Modules: `hardware`, `system`, `network`, `security`, `applications`,
`management`, `inventory`, `identity`, `peripherals`, `installs`. `displays` and
`printers` are accepted as aliases of `peripherals`.

## On disk

| Path | Contents |
|---|---|
| `/Applications/Utilities/Managed Reports Runner.app` | App bundle; `Contents/MacOS/managedreportsrunner` is its only executable |
| `.../Contents/Library/LaunchDaemons/` | The daemon definitions |
| `.../Contents/Resources/profiles/` | Privacy profile template |
| `/etc/paths.d/reportmate` | Puts `Contents/MacOS` on `PATH` |
| `/usr/local/reportmate/macadmins_extension.ext` | Bundled macadmins osquery extension |
| `/Library/Preferences/com.github.reportmate.plist` | System preferences |
| `/Library/Managed Reports/logs/` | `reportmate.log`, rolled daily with 30 days kept, plus per-daemon launchd logs |
| `/Library/Managed Reports/cache/` | Per-run payload cache, newest 24 runs kept |
| `/Library/Managed Reports/appusage.sqlite` | Usage watcher database |

## Schedule

| Label | When | Does |
|---|---|---|
| `com.github.reportmate.hourly` | Every hour | `security,network,management,hardware` with `--storage-mode quick` |
| `com.github.reportmate.fourhourly` | Every 4 hours | `applications,inventory,system,identity,peripherals` |
| `com.github.reportmate.daily` | 09:00, random delay up to 59 minutes | `hardware` with `--storage-mode deep` |
| `com.github.reportmate.allmodules` | 04:00, random delay up to 2 hours | All enabled modules |
| `com.github.reportmate.installs` | No schedule; started by the Munki postflight | `installs` |
| `com.github.reportmate.appusage` | At load, kept alive | Usage watcher |
| `com.github.reportmate.helper` | On demand, when the window connects | Privileged helper |

## Privacy permissions

ReportMate needs Full Disk Access. A privacy (PPPC) profile template ships at
[`Sources/Resources/profiles/ReportMate-FullDiskAccess.mobileconfig`](Sources/Resources/profiles/ReportMate-FullDiskAccess.mobileconfig).
It grants `SystemPolicyAllFiles` and `SystemPolicySysAdminFiles` to the app
(`com.github.reportmate`, which covers every role of its single executable) and
to osquery and the macadmins extension, which run as their own processes.

Before deploying it through your MDM, replace `PayloadOrganization`, the
top-level `PayloadIdentifier` and the `TEAMID0000` placeholder with your own
values, and regenerate the payload UUIDs with `uuidgen`. `build.sh --sign`
re-signs the macadmins extension with your identity, so for your own signed
build put your Team ID in the extension's code requirement too.

Check the app's requirement against your signed build:

```bash
codesign -dr - "/Applications/Utilities/Managed Reports Runner.app"
```

## Build from source

Requirements: an Apple silicon Mac, Xcode (the icon is compiled with `actool`;
CI uses Xcode 26), and Homebrew `bash` — `build.sh` has a
`#!/opt/homebrew/bin/bash` shebang and needs bash 5.

`build.sh` generates `Sources/Generated/ModuleVersions.swift`, which is not
committed, so run it once before `swift build` or `swift test` on a fresh clone.

Compile without packaging.

```bash
./build.sh --skip-pkg --skip-zip --skip-dmg
```

Build the pkg, ZIP and DMG for a given version. The ZIP and DMG hold only the
bare executable; the pkg is the supported install.

```bash
./build.sh --version 2026.01.15.1200
```

Sign and notarize a distribution build. Identities and notary credentials come
from a `.env` file (see [`.env.example`](.env.example)).

```bash
./build.sh --clean --notarize
```

`make build`, `make release`, `make package`, `make sign` and `make notarize`
wrap the same script, and `make test` runs `swift test`. `./build.sh --help`
lists the flags.

CI runs on pushes and pull requests to `main` that touch sources, tests,
`Package.swift`, `build.sh` or the CI workflow: it compiles the release
configuration, compiles the app icon and runs `swift test`. The release workflow
publishes the unsigned pkg and a signed, notarized one, each with its SHA-256, on a `v*`,
`pilot-v*` or `YYYY.MM.DD.HHMM` tag or a manual run.

## License

MIT — see [LICENSE](LICENSE).
