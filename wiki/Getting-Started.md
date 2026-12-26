# Getting Started

The shortest path from a fresh Mac to a device visible in your ReportMate
dashboard. You need a running ReportMate API and a client passphrase or API key
that it accepts.

## 1. Install the package

Deploy a managed login items profile (payload type
`com.apple.servicemanagement`) for `com.github.reportmate` first. Without that
approval the daemons wait in System Settings > General > Login Items &
Extensions and the install fails; on a Mac without MDM, approve them there and
run the installer again.

Download `ReportMate-<version>-signed.pkg` from the repo's Releases page and
install it.

```
sudo installer -pkg ReportMate-<version>-signed.pkg -target /
```

This package is signed and notarized. The unsigned `ReportMate-<version>.pkg`
beside it is for pipelines that re-sign with their own Developer ID; releases up
to `2026.12.09.1604` carry only the unsigned one. See [[Building and Releasing]].

The postinstall script installs osquery 5.21.0 only when the Mac has no osquery
at all, writes default preferences, registers the LaunchDaemons, and starts a
background `--hello` check-in followed by one forced collection of every enabled
module. With `ApiUrl` and a credential already in place (from a profile or a
config package), the device appears in the dashboard within seconds of install.

## 2. Point it at your API

Write the two settings the client needs to reach the API. `ApiUrl` is the base
URL; the client appends `/api/v1/events` itself.

```
sudo defaults write /Library/Preferences/com.github.reportmate ApiUrl -string "https://reportmate.example.com"
```

```
sudo defaults write /Library/Preferences/com.github.reportmate Passphrase -string "your-client-passphrase"
```

For a managed fleet, deliver these through an MDM configuration profile in the
`com.github.reportmate` domain instead; a profile-forced value beats the plist.
See [[Configuration]].

## 3. Grant Full Disk Access

Several modules read TCC-protected locations; without the grant they return
incomplete data or osquery queries time out. Deploy
`ReportMate-FullDiskAccess.mobileconfig` through your MDM after replacing the
`TEAMID0000` placeholder with your own Team ID. The template is in the repo at
`Sources/Resources/profiles/` and inside the installed app at
`/Applications/Utilities/Managed Reports Runner.app/Contents/Resources/profiles/`.
See [[Installation]] for the extension's entry.
For the signed release package, the Team ID to use is the one
`codesign -dv` reports for the installed app.

## 4. Run a collection by hand

The collector refuses to run as anything other than root. The package adds the
app's `Contents/MacOS` to PATH, so open a new shell after installing.

```
sudo managedreportsrunner --run-modules inventory,system -vv
```

You should see a configuration banner, per-module progress, and
`Transmission successful` at the end.

## 5. Verify

Check the client's own log for the outcome of the run.

```
sudo tail -40 "/Library/Managed Reports/logs/reportmate.log"
```

Confirm the daemons are loaded.

```
sudo launchctl list | grep com.github.reportmate
```

Inspect the exact payload that was sent, from the newest cache directory.

```
sudo ls -t "/Library/Managed Reports/cache" | head -1
```

The device appears in the dashboard keyed by its serial number. A device with
serial `SERIAL123` reports as that serial with a UUID derived from it.

## What happens next without you

| Daemon | Schedule | Modules |
|---|---|---|
| `com.github.reportmate.hourly` | every 3600 s | security, network, management, hardware (quick storage) |
| `com.github.reportmate.fourhourly` | every 14400 s | applications, inventory, system, identity, peripherals |
| `com.github.reportmate.daily` | 09:00 plus up to 59 min jitter | hardware (deep storage) |
| `com.github.reportmate.allmodules` | 04:00 plus up to 2 h jitter | all enabled modules |
| `com.github.reportmate.installs` | on demand, kickstarted by Munki | installs |
| `com.github.reportmate.appusage` | continuous | application usage watcher |
| `com.github.reportmate.helper` | on demand, when the GUI connects | privileged helper for the GUI |
