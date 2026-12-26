# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## IMPORTANT: Allowed Technologies

**DO NOT USE PYTHON.** This is a native macOS application. Only the following technologies are permitted:

- **Native Swift** (Swift 6.0+, Swift SDK, Foundation, macOS frameworks)
- **osquery** (primary data collection engine)
- **macadmins osquery extension** (additional macOS-specific tables)
- **Bash** (shell commands as fallback for data collection)

Any new code or modifications MUST use these technologies only. No Python remains in the tree; do not reintroduce it.

### Example: Use `jq` NOT Python for JSON Processing

When parsing system data, use `jq` with bash commands instead of Python:

```bash
# CORRECT: Use jq for JSON processing
system_profiler SPPrintersDataType -json 2>/dev/null | jq '[.SPPrintersDataType[]? | {
    name: (._name // "Unknown"),
    status: (.status // "Unknown"),
    uri: (.uri // ""),
    ppd: (.ppd // ""),
    driverVersion: (.driverversion // ""),
    postScriptVersion: (.psversion // ""),
    cupsVersion: (.cupsversion // ""),
    cupsFilters: [."cups filters"[]? | {
        name: (._name // ""),
        path: (."filter path" // ""),
        version: (."filter version" // "")
    }]
}]'

# WRONG: Never use Python
# python3 -c "import json; ..."  # DO NOT DO THIS
```

The Swift binary should call bash/jq commands via `BashService.swift`, never Python.

## Documentation

The wiki source is `wiki/`, published to the GitHub wiki by a workflow.
A change to behaviour, flags, settings or paths updates the matching page in the same pull request.

## Project Overview

ReportMate macOS Client - A native Swift 6.0 application that collects device telemetry data from macOS endpoints and transmits it to the ReportMate API. Uses osquery as the primary data collection engine with bash fallbacks.

## Build Commands

On a fresh clone run `./build.sh --skip-pkg --skip-zip --skip-dmg` once first: it generates `Sources/Generated/ModuleVersions.swift`, which `swift build` and `swift test` need and which is not committed.

```bash
# Development build
swift build
make build

# Release build
swift build --configuration release
make release

# Run tests
swift test
make test

# Build with code signing
./build.sh --sign

# Full distribution build with notarization
./build.sh --clean --notarize --version 2025.01.15

# Build and install locally for testing
make install
```

## Running the Application

The binary requires root privileges for full system data collection:

```bash
# Run all modules (no arguments opens the window instead)
sudo .build/release/managedreportsrunner -v

# Run specific module
sudo .build/release/managedreportsrunner --run-module security

# Run multiple modules
sudo .build/release/managedreportsrunner --run-modules security,network,hardware

# Collect only (no transmission)
sudo .build/release/managedreportsrunner --collect-only
```

## Architecture

### Source Structure

```
Sources/
├── ReportMateClient.swift       # CLI entry point (@main), argument parsing
├── Core/
│   ├── ReportMateCore.swift     # Main coordinator, orchestrates services
│   ├── AppVersion.swift         # Auto-generated at build time (do not edit)
│   ├── Configuration/           # ConfigurationManager - plist/env/CLI config hierarchy
│   ├── Services/
│   │   ├── APIClient.swift      # HTTP client for ReportMate API
│   │   ├── BashService.swift    # Shell command execution
│   │   └── ProcessRunner.swift  # Process execution with timeouts
│   └── Utils/                   # SystemUtils for device info
├── DataCollection/
│   ├── DataCollectionService.swift  # Coordinates module execution
│   ├── OSQueryService.swift         # osquery integration with macadmins extension
│   ├── Modules/                     # Module processors (one per data type)
│   │   ├── ModuleProcessor.swift    # Base protocol + executeWithFallback()
│   │   ├── HardwareModuleProcessor.swift
│   │   ├── SecurityModuleProcessor.swift
│   │   └── ...
│   └── Services/
│       └── ApplicationUsageService.swift  # SQLite app usage tracking
├── Models/
│   ├── DeviceModels.swift       # DeviceInfo, EventMetadata, UnifiedDevicePayload
│   └── Modules/                 # Data models for each module type
├── App/                         # The one executable: window, helper, watcher or collector by argv
│   ├── AppEntry.swift           # @main, picks the role from the arguments
│   ├── ReportMateApp.swift      # SwiftUI App (the window)
│   ├── Models/                  # ModuleDefinition etc.
│   ├── ViewModels/              # SettingsViewModel, RunnerViewModel
│   └── Views/                   # ContentView, SettingsView, RunnerView
├── Helper/                      # Privileged XPC helper library (--helper)
└── Watcher/                     # App usage watcher library (--appusage)
```

### Data Collection Flow

1. `ReportMateClient` parses CLI args, initializes `ConfigurationManager`
2. `ConfigurationManager` loads settings: defaults → user plist → environment → system plist → configuration profile → CLI args
3. For each enabled module, creates a `ModuleProcessor` subclass
4. `ModuleProcessor.executeWithFallback()` tries: osquery → bash
5. Results aggregated into `UnifiedDevicePayload` matching Windows client format
6. `APIClient` transmits to ReportMate API

### Module Processors

Each module processor extends `BaseModuleProcessor` and implements `collectData()`. The base class provides `executeWithFallback(osquery:bash:)` - use only osquery and bash for data collection.

Available modules: `hardware`, `system`, `network`, `security`, `applications`, `management`, `inventory`, `identity`, `peripherals`, `installs`. `displays` and `printers` are accepted as aliases of `peripherals`.

### Configuration Hierarchy (highest to lowest precedence)

1. Command-line arguments
2. Managed preferences from an MDM configuration profile (`com.github.reportmate`)
3. System plist (`/Library/Preferences/com.github.reportmate.plist`)
4. Environment variables (`REPORTMATE_*` prefix; never the passphrase or API key)
5. User plist (`~/Library/Managed Reports/reportmate.plist`)
6. Embedded defaults

## Key Dependencies

- **swift-argument-parser**: CLI argument parsing
- **swift-log**: Structured logging
- **async-http-client**: API communication
- **SQLite.swift**: App usage persistence

## Build Script Notes

- `build.sh` generates `AppVersion.swift` with the version at build time and restores placeholder on exit
- Signing requires `.env` file with `SIGNING_IDENTITY_APP` and `SIGNING_IDENTITY_INSTALLER`
- PKG installer creates an app bundle at `/Applications/Utilities/Managed Reports Runner.app`
- `Contents/MacOS/managedreportsrunner` is the bundle's only Mach-O and its `CFBundleExecutable`. No arguments opens the window, `--helper` serves the privileged XPC helper, `--appusage` runs the usage watcher, `--register-daemons` / `--unregister-daemons` manage the daemons, anything else is the collector. No symlinks or wrappers
- `/etc/paths.d/reportmate` puts `Contents/MacOS` on PATH
- LaunchDaemons live in `Contents/Library/LaunchDaemons` with `BundleProgram`, and postinstall registers them with SMAppService (`managedreportsrunner --register-daemons`). They need a managed login-items profile for `com.github.reportmate` to run without user approval

## LaunchDaemons

The installer creates multiple daemons with different schedules:
- `com.github.reportmate.hourly` - security, network, management, hardware (quick storage mode)
- `com.github.reportmate.fourhourly` - applications, inventory, system, identity, peripherals
- `com.github.reportmate.daily` - hardware with deep storage analysis (random offset within the hour after 09:00)
- `com.github.reportmate.allmodules` - full collection, random offset in the 04:00-06:00 window
- `com.github.reportmate.installs` - installs module, no schedule; kickstarted by the Munki postflight
- `com.github.reportmate.appusage` - the persistent app usage watcher (RunAtLoad + KeepAlive)
- `com.github.reportmate.helper` - the privileged XPC helper, started on demand

## Worktrees

Create development worktrees **inside this repo** at `./.worktrees/<name>` — never as sibling `<repo>.worktree` folders next to it. Use the global `git wt` alias, which resolves the repo root and places the worktree under `.worktrees/` from any subdirectory:

```bash
git wt <name> [branch]
```

That runs `git worktree add .worktrees/<name> [branch]`. Keep `/.worktrees/` listed in this repo's `.gitignore`.
