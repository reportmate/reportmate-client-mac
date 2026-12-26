# Managed Reports Runner App

`/Applications/Utilities/Managed Reports Runner.app` is the GUI for the client.
It runs the bundle's one executable, `managedreportsrunner` (bundle id
`com.github.reportmate`), and does every privileged action through the same
executable started with `--helper` as a root LaunchDaemon. Standard users can
open it, start a collection and read the logs; saving a setting needs an
administrator.

The window has three toolbar tabs: Prefs, Run and Logs.

## Prefs

Prefs edits `ApiUrl`, `DeviceId`, `LogLevel`, `Timeout`, `OsqueryPath`,
`OsqueryExtensionPath`, `ExtensionEnabled`, `NetworkQualityEnabled` and
`EnabledModules` in `/Library/Preferences/com.github.reportmate.plist`, and
shows whether a passphrase is set. `NetworkQualityEnabled` is not in releases up
to `2026.12.09.1604`.

- Values are read straight from the plist file rather than through `cfprefsd`,
  so the window shows what the daemons see.
- Edits are held until you click Save (Cmd-S; Revert discards them). Save asks
  for an administrator's name and password and writes the changed keys through
  the helper. Clearing the API URL, Device ID or a path field removes the key.
- A key a configuration profile forces shows the forced value, disabled, and
  cannot be edited; a banner under the header says why. A forced
  `EnabledModules` disables the module cards. When a profile manages every
  editable setting there is no Save button.

The Collection Schedules card reads the job plists bundled in the app: each job's timing and modules,
without the modules `EnabledModules` turns off. Releases up to `2026.12.09.1604` show a fixed list
there that does not match what the jobs run.

A read-only Services card below the settings lists the ReportMate launchd jobs
and their state.

The other runner settings (`Passphrase`, `ApiKey`, `CollectionInterval`,
`StorageMode`, `CompressPayload`, `MaxRetryAttempts` and the timeouts) have no
control in the window; set them with `defaults`, a profile or the environment
(secrets never from the environment). See [[Configuration]].

## Run

Run starts a collection of the selected modules and streams the runner's output
into a console, coloured by level. The app always runs the CLI at `-vvv`, with
`--run-modules <selected>` when any module is selected. A Debug checkbox hides
or shows debug lines, Stop ends the run, and the run status turns red or orange
when the run logged errors or warnings.

If the helper cannot be reached, the app falls back to launching the CLI itself
and says so in the console. That direct run is not privileged, so it only
succeeds when the app itself is running as root; otherwise the CLI stops with
`ERROR: You must run this as root!`.

## Logs

Logs lists every `.log` file in `/Library/Managed Reports/logs` in reverse name
order and shows the selected file with each line coloured by level. When the
folder holds no logs yet, it says so instead of showing an empty pane. See
[[Logging]] for what each file is.

## The privileged helper

| Item | Value |
|---|---|
| Binary | `.../Managed Reports Runner.app/Contents/MacOS/managedreportsrunner --helper` |
| LaunchDaemon | `Contents/Library/LaunchDaemons/com.github.reportmate.helper.plist`, registered with SMAppService |
| Mach service | `com.github.reportmate.helper` |
| Logs | Unified log, subsystem `com.github.reportmate.helper` |

launchd starts the helper on demand when the app connects. It enforces four
rules, defined in `HelperPolicy` and covered by unit tests:

1. **Who may connect.** Only this app's own signed executable: the helper
   applies its own designated requirement to each connection, and the system
   checks it on every message, so a recycled PID cannot impersonate the app. An
   unsigned or ad-hoc build has no Team ID and rejects every connection, so the
   GUI needs a signed build.
2. **What it runs.** The CLI at
   `/Applications/Utilities/Managed Reports Runner.app/Contents/MacOS/managedreportsrunner`,
   only with `-v`, `-vv`, `-vvv` and `--run-modules` followed by a list of
   lowercase module names, and at least one of these arguments is required. It
   refuses to run the CLI unless the binary and every
   folder above it are real directories, owned by root and not writable by
   anyone else (group write is tolerated for `wheel` and `admin`).
3. **What it writes.** Only eleven keys (`CollectionInterval` and
   `StorageMode` are writable but have no control), only in the
   `com.github.reportmate` domain, at system level. Every preference write needs
   administrator authorization.
4. **What it leaves alone.** A key a configuration profile manages is never
   written or removed. The helper checks both `CFPreferencesAppValueIsForced`
   and the file `/Library/Managed Preferences/com.github.reportmate.plist`
   directly, because a long-running helper keeps the managed layer it saw at
   launch and would otherwise miss a profile installed later.

To confirm the helper is loaded:

```
sudo launchctl print system/com.github.reportmate.helper
```
