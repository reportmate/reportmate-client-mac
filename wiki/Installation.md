# Installation

What the package puts on disk, what the install scripts do, and how the agent is
scheduled. Everything here is what `build.sh` writes into the pkg's `preinstall`
and `postinstall`.

## Requirements

- macOS 14 (Sonoma) or later — the Swift package declares `.macOS(.v14)`.
- Apple silicon. The build is arm64 only.
- A managed login items (service management) profile, payload type
  `com.apple.servicemanagement`, for `com.github.reportmate`, deployed before
  the package. Without approval the daemons wait in System Settings > General >
  Login Items & Extensions, do not run, and the install fails.
- Root. `managedreportsrunner` exits immediately with
  `ERROR: You must run this as root!` for any other uid.
- osquery. The client uses whatever official osquery the Mac already has (see
  [[Architecture]] for how it is found and checked). The postinstall downloads
  and installs osquery 5.21.0 from the upstream GitHub release only when it finds
  no osquery at `/usr/local/bin/osqueryi`, at
  `/opt/osquery/lib/osquery.app/Contents/MacOS/osqueryd`, or as any
  `osquery.app` under `/opt`. It never installs over an existing copy, because
  Installer would relocate the new bundle on top of the other tool's. Collection
  still works without osquery, since every module has a shell fallback, but with
  less detail.

## File layout

| Path | Contents |
|---|---|
| `/Applications/Utilities/Managed Reports Runner.app` | The app bundle (bundle id `com.github.reportmate`); holds the one executable |
| `.../Contents/MacOS/managedreportsrunner` | The only executable: GUI, privileged helper (`--helper`), usage watcher (`--appusage`) and collector |
| `.../Contents/Library/LaunchDaemons/` | The daemon plists (registered from here) |
| `.../Contents/Resources/module-schedules.json` | Declarative description of the schedules below |
| `.../Contents/Resources/profiles/ReportMate-FullDiskAccess.mobileconfig` | PPPC profile template |
| `.../Contents/Resources/Assets.car`, `ReportMate.icns` | App icon |
| `/usr/local/reportmate/macadmins_extension.ext` | Bundled macadmins osquery extension |
| `/etc/paths.d/reportmate` | Adds the bundle's `Contents/MacOS` to PATH |
| `/Library/Managed Reports/logs/` | All logs |
| `/Library/Managed Reports/cache/` | Per-run payload cache and the storage-analysis cache |
| `/Library/Managed Reports/appusage.sqlite` | Watcher database |
| `/Library/Preferences/com.github.reportmate.plist` | System preferences |

The pkg identifier is `com.github.reportmate`. A component plist marks the app
bundle non-relocatable, so macOS Installer cannot move it somewhere else and
leave the daemons pointing at nothing.

## What preinstall does

1. Kills any running `managedreportsrunner` and `reportmate-appusage`.
2. Removes app bundles left at older locations, and any
   `ReportMate-N.localized` duplicates macOS Installer created on past upgrades.

Daemon teardown and registration both happen in the postinstall.

## What postinstall does

1. Creates `/Library/Managed Reports/logs` and deletes the unrotated log files
   older releases left there.
2. Installs osquery if none is present (see Requirements).
3. Re-registers the app bundle with LaunchServices.
4. Removes the retired `ReportMateApp`, `ReportMateHelper`, symlink, wrapper and
   `reportmate-appusage`.
5. Removes legacy plists from `/Library/LaunchDaemons`, runs
   `launchctl enable system/<label>` for each label (clearing any recorded manual
   disable, which would otherwise keep the daemon off), registers the seven
   daemons in `Contents/Library/LaunchDaemons` with SMAppService
   (`--register-daemons`) and verifies each. A plist is written back to
   `/Library/LaunchDaemons` only to recover a job that failed to load. The
   install fails if a daemon is waiting for Login Items approval or cannot be
   loaded.
6. Writes `/etc/paths.d/reportmate`.
7. Installs the Munki postflight integration if `/usr/local/munki` exists.
8. Writes preference defaults, but only for keys that do not already exist, so
   an MDM profile or config package is never overwritten on upgrade.
9. Starts, in one backgrounded shell, a `--hello` check-in so the device appears
   in the dashboard within seconds, then one `--force --storage-mode quick`
   collection of every enabled module, so a Mac shelved straight after
   enrolment still reports identity and its logged-in user. Quick storage keeps
   that first run short; the daily deep job does the full walk.

## LaunchDaemons

The six collection and watcher daemons write launchd's stdout and stderr capture
to `/Library/Managed Reports/logs/launchd-<label>.log`, run `Nice 10` with
`ProcessType Background`, and set `AssociatedBundleIdentifiers` to
`com.github.reportmate`. The collection daemons also set `AbandonProcessGroup`.

| Label | Trigger | Command |
|---|---|---|
| `com.github.reportmate.hourly` | `StartInterval` 3600 | `--run-modules security,network,management,hardware --storage-mode quick` |
| `com.github.reportmate.fourhourly` | `StartInterval` 14400 | `--run-modules applications,inventory,system,identity,peripherals` |
| `com.github.reportmate.daily` | `StartCalendarInterval` 09:00 | `--run-modules hardware --storage-mode deep --random-delay 3540` |
| `com.github.reportmate.allmodules` | `StartCalendarInterval` 04:00 | `--random-delay 7200`; no module flags, so every enabled module |
| `com.github.reportmate.installs` | none; kickstarted on demand | `--run-modules installs --force` |
| `com.github.reportmate.appusage` | `RunAtLoad` + `KeepAlive` | `--appusage` |
| `com.github.reportmate.helper` | `MachServices` `com.github.reportmate.helper`; launchd starts it when the GUI connects | `--helper` |

Every job runs the app's own executable, so the Command column lists only its
arguments. The daemons are registered with SMAppService and need approval, which
the managed login items profile grants silently. See
[[Managed Reports Runner App]].

The two calendar jobs pass `--random-delay` (3540 s daily, 7200 s all-modules)
and the collector waits a random time up to that before starting. launchd has no
native trigger jitter, and a fixed calendar time fires at the same instant on
every Mac in the fleet, which would put the whole estate on the API in one
minute. The interval-driven jobs need no jitter: their clock starts at daemon
load, which is boot time, and that is already spread.

The installs daemon deliberately has no schedule. See below.

## Munki integration

Munki honours exactly one `/usr/local/munki/postflight`. If Munki is present,
the postinstall replaces it with a wrapper that runs every executable in
`/usr/local/munki/postflight.d/` in name order, passing Munki's runtype through,
and logs each one to `/Library/Managed Reports/logs/reportmate-postflight.log`.
An existing postflight is moved into `postflight.d/` first, under a name that
reflects what it appeared to belong to (`munkireport.sh`, `sal.sh`, or
`original.sh`), so an incumbent reporting tool keeps working.

ReportMate's own entry is `postflight.d/reportmate.sh`. It does not run the
collection itself: Munki allows a postflight only 60 seconds, and Munki's
daemons do not set `AbandonProcessGroup`, so launchd kills the whole process
group the moment the run ends and a child started here cannot outlive it.
Instead it calls:

```
launchctl kickstart -k system/com.github.reportmate.installs
```

That hands the collection to launchd, which owns it independently of the Munki
run. If the kickstart fails, the script falls back to running the collection
inline. This postflight is the only scheduled path for the installs module
outside the nightly all-modules run.

The wrapper skips non-executables, dotfiles, and any file that contains its own
header string — a copy of the wrapper inside the directory it orchestrates would
recurse forever.

If the existing postflight already runs `postflight.d/` itself (for example
Zentral or Sal), it is left in place and only `reportmate.sh` is added. Releases
up to `2026.12.09.1604` move it into `postflight.d/` like any other postflight, where it
runs itself without end; on such a Mac, move it back to
`/usr/local/munki/postflight` after installing one of them.

## Privacy permissions

`Sources/Resources/profiles/ReportMate-FullDiskAccess.mobileconfig` is a PPPC
payload (`com.apple.TCC.configuration-profile-policy`) granting
`SystemPolicyAllFiles` and `SystemPolicySysAdminFiles` to three identities:

| Identifier | Why |
|---|---|
| `com.github.reportmate` | The app, in every role |
| `io.osquery.agent` | Osquery reads of protected system data |
| `macadmins_extension` | Runs as its own process with its own TCC identity; without an independent grant it hangs in a sandbox check and `osqueryi` blocks waiting on its socket |

The osquery and macadmins requirements are pinned to those projects' own Team
IDs. The ReportMate entries carry a `TEAMID0000` placeholder; replace it with
your Team ID before deploying, or the requirement will never match your signed
build.

When you build with `build.sh --sign`, the bundled extension is re-signed with
your own identity (notarization requires a hardened runtime the upstream binary
lacks), and a signed runner only loads an extension carrying its own Team ID. In
that case the extension's code requirement in the profile must name your Team ID
too, not the upstream one.

## Uninstalling the Munki hook

Remove ReportMate's script and, if you want the original tool back in the
postflight slot directly, move it out of `postflight.d/`.

```
sudo rm /usr/local/munki/postflight.d/reportmate.sh
```

Leaving the wrapper in place is harmless and keeps the slot shareable for other
tools.

## Uninstalling the daemons

Unregister the LaunchDaemons before deleting the app, because the command is part
of the app.

```
sudo "/Applications/Utilities/Managed Reports Runner.app/Contents/MacOS/managedreportsrunner" --unregister-daemons
```

This does not touch a plist the postinstall wrote to `/Library/LaunchDaemons` to
recover a job. Boot out and delete any `com.github.reportmate.*.plist` found
there.
