#!/opt/homebrew/bin/bash

# ReportMate Unified Build Script
# One-stop build script that replicates the CI pipeline locally.
# Builds PKG installer, signs, and optionally notarizes for distribution.

set -e

# Load environment variables from .env if it exists
if [ -f "${BASH_SOURCE%/*}/.env" ]; then
    echo "[INFO] Loading configuration from .env"
    set -a
    source "${BASH_SOURCE%/*}/.env"
    set +a
fi

# ═══════════════════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════

PROJECT_NAME="ReportMate"
APP_NAME="Managed Reports Runner"
PRODUCT_NAME="managedreportsrunner"
BUNDLE_ID="com.github.reportmate"
PKG_IDENTIFIER="com.github.reportmate"

# Signing configuration - must be provided via .env or flags
# No defaults to avoid exposing personal/org info in public repo
TEAM_ID="${TEAM_ID:-}"
SIGNING_IDENTITY_APP="${SIGNING_IDENTITY_APP:-}"
SIGNING_IDENTITY_INSTALLER="${SIGNING_IDENTITY_INSTALLER:-}"
SIGNING_TIMESTAMP="${SIGNING_TIMESTAMP:-true}"
SIGNING_KEYCHAIN="${SIGNING_KEYCHAIN:-}"
NOTARIZATION_APPLE_ID="${NOTARIZATION_APPLE_ID:-}"
NOTARIZATION_PASSWORD="${NOTARIZATION_PASSWORD:-}"

# Directories
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${SCRIPT_DIR}/build"
PKG_DIR="${BUILD_DIR}/pkg"
RESOURCES_DIR="${BUILD_DIR}/resources"
DIST_DIR="${SCRIPT_DIR}/release"
OUTPUT_DIR="${BUILD_DIR}/output"

# ═══════════════════════════════════════════════════════════════════════════
# DEFAULT OPTIONS
# ═══════════════════════════════════════════════════════════════════════════

VERSION=""
CONFIGURATION="release"
CLEAN=false
SIGN=false
DISTRIBUTION=false
NOTARIZE=false
SKIP_BUILD=false
SKIP_PKG=false
SKIP_ZIP=false
SKIP_DMG=false
API_URL=""
VERBOSE=false
INSTALL=false
CREATE_TAG=false
CREATE_RELEASE=false

# ═══════════════════════════════════════════════════════════════════════════
# COLORS & LOGGING
# ═══════════════════════════════════════════════════════════════════════════

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
NC='\033[0m'

log_success() { echo -e "${GREEN}[SUCCESS] $1${NC}"; }
log_warn()    { echo -e "${YELLOW}[WARN] $1${NC}"; }
log_error()   { echo -e "${RED}[ERROR] $1${NC}"; }
log_info()    { echo -e "${CYAN}[INFO] $1${NC}"; }
log_header()  { echo -e "${MAGENTA}$1${NC}"; }
log_step()    { echo -e "${YELLOW}$1${NC}"; }

# ═══════════════════════════════════════════════════════════════════════════
# HELP
# ═══════════════════════════════════════════════════════════════════════════

show_help() {
    cat << EOF
ReportMate Unified Build Script

USAGE:
    $0 [OPTIONS]

OPTIONS:
    --version <VERSION>     Version to build (default: YYYY.MM.DD.HHMM)
    --debug                 Build in debug configuration
    --release               Build in release configuration (default)
    
    --clean                 Clean all build artifacts first
    --skip-build            Skip the Swift build step
    --skip-pkg              Skip PKG installer creation
    --skip-zip              Skip ZIP creation
    --skip-dmg              Skip DMG creation
    
    --sign                  Sign executable for development
    --distribution          Sign with Developer ID for distribution
    --notarize              Sign, notarize, and staple for distribution
    
    --api-url <URL>         Default API URL to configure in the installer
    --install               Install the built package after building
    
    --create-tag            Create and push a git tag
    --create-release        Create a GitHub release (requires gh CLI)
    
    --verbose               Enable verbose output
    --help                  Show this help message

EXAMPLES:
    # Simple build
    $0

    # Clean release build with signing
    $0 --clean --sign

    # Full distribution build with notarization
    $0 --clean --notarize --version 2025.11.30

    # Build and install locally
    $0 --sign --install

    # Build specific version with API URL
    $0 --version "2025.11.30" --api-url "https://reportmate.example.edu"

    # Create release
    $0 --notarize --create-tag --create-release

EOF
    exit 0
}

# ═══════════════════════════════════════════════════════════════════════════
# PARSE ARGUMENTS
# ═══════════════════════════════════════════════════════════════════════════

while [[ $# -gt 0 ]]; do
    case $1 in
        --version)
            VERSION="$2"
            shift 2
            ;;
        --debug)
            CONFIGURATION="debug"
            shift
            ;;
        --release)
            CONFIGURATION="release"
            shift
            ;;
        --clean)
            CLEAN=true
            shift
            ;;
        --skip-build)
            SKIP_BUILD=true
            shift
            ;;
        --skip-pkg)
            SKIP_PKG=true
            shift
            ;;
        --skip-zip)
            SKIP_ZIP=true
            shift
            ;;
        --skip-dmg)
            SKIP_DMG=true
            shift
            ;;
        --sign)
            SIGN=true
            shift
            ;;
        --distribution)
            DISTRIBUTION=true
            SIGN=true
            shift
            ;;
        --notarize)
            NOTARIZE=true
            DISTRIBUTION=true
            SIGN=true
            shift
            ;;
        --api-url)
            API_URL="$2"
            shift 2
            ;;
        --install)
            INSTALL=true
            shift
            ;;
        --create-tag)
            CREATE_TAG=true
            shift
            ;;
        --create-release)
            CREATE_RELEASE=true
            shift
            ;;
        --verbose)
            VERBOSE=true
            shift
            ;;
        --help|-h)
            show_help
            ;;
        *)
            log_error "Unknown option: $1"
            echo "Use --help for usage information"
            exit 1
            ;;
    esac
done

# Change to script directory to ensure relative paths work
cd "$SCRIPT_DIR"

# ═══════════════════════════════════════════════════════════════════════════
# VERSION
# ═══════════════════════════════════════════════════════════════════════════

# Generate version dynamically: YYYY.MM.DD.HHMM
if [ -z "$VERSION" ]; then
    VERSION="$(date +%Y.%m.%d.%H%M)"
fi

# Split version: 2026.03.07.1012 → MARKETING_VERSION=2026.03.07, BUILD_NUMBER=202603071012
# CFBundleShortVersionString shows the date; CFBundleVersion carries every digit so it
# always increases from one build to the next. The installer compares CFBundleVersion,
# and an HHMM-only build number would go backwards on a later day with an earlier time.
MARKETING_VERSION="$(echo "$VERSION" | sed 's/\.[^.]*$//')"
BUILD_NUMBER="$(echo "$VERSION" | tr -d '.')"

# Export as REPORTMATE_VERSION for envsubst substitution in scripts and build-info.yaml
export REPORTMATE_VERSION="$VERSION"

# ═══════════════════════════════════════════════════════════════════════════
# HEADER
# ═══════════════════════════════════════════════════════════════════════════

log_header "ReportMate macOS Build Script"
echo ""
log_info "Version: ${VERSION}"
log_info "Configuration: ${CONFIGURATION}"
log_info "Sign: ${SIGN}"
log_info "Distribution: ${DISTRIBUTION}"
log_info "Notarize: ${NOTARIZE}"
echo ""

# ═══════════════════════════════════════════════════════════════════════════
# PREREQUISITES
# ═══════════════════════════════════════════════════════════════════════════

log_step "Checking prerequisites..."

if ! command -v swift &> /dev/null; then
    log_error "Swift is not installed or not in PATH"
    exit 1
fi

if ! command -v xcodebuild &> /dev/null; then
    log_error "Xcode command line tools are not installed"
    exit 1
fi

SWIFT_VERSION=$(swift --version 2>&1 | head -n 1 | sed 's/.*Swift version \([0-9]\+\.[0-9]\+\).*/\1/')
log_success "Swift version: ${SWIFT_VERSION}"

# ═══════════════════════════════════════════════════════════════════════════
# CLEAN
# ═══════════════════════════════════════════════════════════════════════════

if [ "$CLEAN" = true ]; then
    log_step "Cleaning build artifacts..."
    swift package clean 2>/dev/null || true
    rm -rf "${OUTPUT_DIR}" "${DIST_DIR}" .build/release .build/debug
    log_success "Clean complete"
fi

# Create directories
mkdir -p "${OUTPUT_DIR}" "${DIST_DIR}"

# ═══════════════════════════════════════════════════════════════════════════
# GENERATE VERSION FILE
# ═══════════════════════════════════════════════════════════════════════════

# Generate AppVersion.swift with hardcoded version at build time
cat > "${SCRIPT_DIR}/Sources/Core/AppVersion.swift" << EOF
import Foundation

/// Centralized version management for ReportMate macOS client
/// Version format: YYYY.MM.DD.HHMM (build timestamp)
/// This file is auto-generated at build time - do not edit manually
public enum AppVersion {
    /// The current application version (generated at build time)
    public static let current: String = "${VERSION}"
    
    /// Short version for display
    public static var short: String {
        let parts = current.split(separator: ".")
        if parts.count >= 3 {
            return "\\(parts[0]).\\(parts[1]).\\(parts[2])"
        }
        return current
    }
    
    /// Build number (HHMM portion or full version)
    public static var build: String {
        let parts = current.split(separator: ".")
        if parts.count >= 4 {
            return String(parts[3])
        }
        return current
    }
}
EOF

log_info "Generated AppVersion.swift with version: ${VERSION}"

# Function to restore AppVersion.swift placeholder
restore_version_placeholder() {
    cat > "${SCRIPT_DIR}/Sources/Core/AppVersion.swift" << 'EOF'
import Foundation

/// Centralized version management for ReportMate macOS client
/// Version format: YYYY.MM.DD.HHMM (build timestamp)
/// This file is auto-generated at build time - do not edit manually
public enum AppVersion {
    /// The current application version (generated at build time)
    public static let current: String = "YYYY.MM.DD.HHMM"
    
    /// Short version for display
    public static var short: String {
        let parts = current.split(separator: ".")
        if parts.count >= 3 {
            return "\(parts[0]).\(parts[1]).\(parts[2])"
        }
        return current
    }
    
    /// Build number (HHMM portion or full version)
    public static var build: String {
        let parts = current.split(separator: ".")
        if parts.count >= 4 {
            return String(parts[3])
        }
        return current
    }
}
EOF
    log_info "Restored AppVersion.swift placeholder"
}

# Set trap to restore placeholder on exit
trap restore_placeholders EXIT

# ═══════════════════════════════════════════════════════════════════════════
# GENERATE PER-MODULE VERSIONS FROM GIT HISTORY
# ═══════════════════════════════════════════════════════════════════════════

log_step "Generating per-module versions from git history..."

FALLBACK_VERSION="$(date +%Y.%m.%d.%H%M)"
GENERATED_DIR="${SCRIPT_DIR}/Sources/Generated"
mkdir -p "$GENERATED_DIR"

# Module file map: moduleId -> space-separated list of tracked source files
declare -A MODULE_FILES
MODULE_FILES[applications]="Sources/DataCollection/Modules/ApplicationsModuleProcessor.swift Sources/Models/Modules/AnalyticsModels.swift"
MODULE_FILES[hardware]="Sources/DataCollection/Modules/HardwareModuleProcessor.swift Sources/Models/Modules/HardwareModels.swift"
MODULE_FILES[identity]="Sources/DataCollection/Modules/IdentityModuleProcessor.swift Sources/Models/Modules/IdentityModels.swift"
MODULE_FILES[installs]="Sources/DataCollection/Modules/InstallsModuleProcessor.swift Sources/Models/Modules/InstallsModels.swift"
MODULE_FILES[inventory]="Sources/DataCollection/Modules/InventoryModuleProcessor.swift Sources/Models/Modules/InventoryModels.swift"
MODULE_FILES[management]="Sources/DataCollection/Modules/ManagementModuleProcessor.swift Sources/Models/Modules/ManagementModels.swift Sources/DataCollection/Services/ManagedLogSurvey.swift Sources/Models/Modules/LogsModels.swift"
MODULE_FILES[network]="Sources/DataCollection/Modules/NetworkModuleProcessor.swift Sources/Models/Modules/NetworkModels.swift"
MODULE_FILES[peripherals]="Sources/DataCollection/Modules/PeripheralsModuleProcessor.swift Sources/Models/Modules/PeripheralsModels.swift"
MODULE_FILES[security]="Sources/DataCollection/Modules/SecurityModuleProcessor.swift Sources/Models/Modules/SecurityModels.swift"
MODULE_FILES[system]="Sources/DataCollection/Modules/SystemModuleProcessor.swift Sources/Models/Modules/SystemModels.swift"

VERSION_CASES=""
for module_id in $(echo "${!MODULE_FILES[@]}" | tr ' ' '\n' | sort); do
    files="${MODULE_FILES[$module_id]}"
    module_version="$FALLBACK_VERSION"
    
    git_date=$(git log --format=%cd --date=format:%Y.%m.%d.%H%M -1 -- $files 2>/dev/null)
    if [ -n "$git_date" ]; then
        module_version="$git_date"
    fi
    
    VERSION_CASES="${VERSION_CASES}        case \"${module_id}\": return \"${module_version}\"\n"
    [ "$VERBOSE" = true ] && log_info "  ${module_id} = ${module_version}"
done

cat > "${GENERATED_DIR}/ModuleVersions.swift" << EOF
import Foundation

/// Per-module versions derived from git commit history
/// Format: YYYY.MM.DD.HHMM — reflects last change to each module's source files
/// This file is auto-generated at build time — do not edit manually
public enum ModuleVersions {
    public static func version(for moduleId: String) -> String {
        switch moduleId.lowercased() {
$(echo -e "$VERSION_CASES")        default: return "0.0.0.0000"
        }
    }
}
EOF

log_success "Generated ModuleVersions.swift with ${#MODULE_FILES[@]} module versions"

# Function to restore ModuleVersions.swift placeholder
restore_module_versions_placeholder() {
    cat > "${GENERATED_DIR}/ModuleVersions.swift" << 'MVEOF'
import Foundation

/// Per-module versions derived from git commit history
/// Format: YYYY.MM.DD.HHMM — reflects last change to each module's source files
/// This file is auto-generated at build time — do not edit manually
public enum ModuleVersions {
    public static func version(for moduleId: String) -> String {
        return "0.0.0.0000"
    }
}
MVEOF
    log_info "Restored ModuleVersions.swift placeholder"
}

# Combined cleanup function for both generated files
restore_placeholders() {
    restore_version_placeholder
    restore_module_versions_placeholder
}

# ═══════════════════════════════════════════════════════════════════════════
# BUILD
# ═══════════════════════════════════════════════════════════════════════════

if [ "$SKIP_BUILD" = false ]; then
    log_step "Building ${PROJECT_NAME}..."
    
    BUILD_FLAGS="-c ${CONFIGURATION} --arch arm64"
    if [ "$VERBOSE" = true ]; then
        BUILD_FLAGS="${BUILD_FLAGS} --verbose"
    fi
    
    # Pass version to Swift via environment variable
    export REPORTMATE_VERSION="$VERSION"
    
    # Record the SDK the binaries are linked against. Some toolchains write the
    # deployment target as the SDK version, and AppKit then keeps the pre-macOS 26
    # window chrome (a title bar plus a small tab strip) instead of toolbar tabs.
    SDK_VERSION="$(xcrun --show-sdk-version 2>/dev/null)"
    if [ -n "$SDK_VERSION" ]; then
        BUILD_FLAGS="${BUILD_FLAGS} -Xlinker -platform_version -Xlinker macos -Xlinker 14.0 -Xlinker ${SDK_VERSION}"
    fi

    swift build ${BUILD_FLAGS}
else
    log_info "Skipping build step"
fi

BUILD_PATH="$(swift build -c "$CONFIGURATION" --arch arm64 --show-bin-path)"
EXECUTABLE_PATH="${BUILD_PATH}/${PRODUCT_NAME}"
if [ ! -f "$EXECUTABLE_PATH" ]; then
    log_error "Executable not found at: $EXECUTABLE_PATH"
    exit 1
fi
if [ "$(lipo -archs "$EXECUTABLE_PATH")" != arm64 ]; then
    log_error "Expected an arm64-only executable at: $EXECUTABLE_PATH"
    exit 1
fi

# Stamp a copied GUI or helper binary with the SDK it was built against. The
# -platform_version linker flag above can be lost on its way to the linker in a
# SwiftPM build, leaving the binary marked with the 14.0 SDK, and
# AppKit then draws the pre-macOS 26 window chrome. vtool rewrites the load
# command after linking, before signing, which always takes.
stamp_build_version() {
    local bin="$1"
    local sdk
    sdk="$(xcrun --show-sdk-version 2>/dev/null)"
    [ -n "$sdk" ] || { log_warn "No SDK version from xcrun; ${bin} keeps its linked build version"; return 0; }
    vtool -set-build-version macos 14.0 "$sdk" -replace -output "${bin}.stamped" "$bin" \
        && mv "${bin}.stamped" "$bin" \
        || { log_error "vtool could not stamp ${bin}"; exit 1; }
}

# Copy the one executable to release. It is the app's CFBundleExecutable and
# also the helper, the usage watcher and the collector (Sources/App/AppEntry.swift).
cp "$EXECUTABLE_PATH" "${DIST_DIR}/${PRODUCT_NAME}"
stamp_build_version "${DIST_DIR}/${PRODUCT_NAME}"

# ═══════════════════════════════════════════════════════════════════════════
# CODE SIGNING
# ═══════════════════════════════════════════════════════════════════════════

if [ "$SIGN" = true ]; then
    log_step "Code signing..."
    
    # Validate signing identity is provided
    if [ -z "$SIGNING_IDENTITY_APP" ]; then
        log_error "SIGNING_IDENTITY_APP not set. Please configure in .env or export it."
        exit 1
    fi
    
    if [ "$DISTRIBUTION" = true ]; then
        SIGNING_IDENTITY="$SIGNING_IDENTITY_APP"
        ENTITLEMENTS_FILE="${SCRIPT_DIR}/ReportMate-Distribution.entitlements"
        log_info "Signing for distribution with: ${SIGNING_IDENTITY}"
    else
        SIGNING_IDENTITY="$SIGNING_IDENTITY_APP"
        ENTITLEMENTS_FILE="${SCRIPT_DIR}/ReportMate.entitlements"
        log_info "Signing for development with: ${SIGNING_IDENTITY}"
    fi
    
    CODESIGN_ARGS=(
        --force
        --sign "$SIGNING_IDENTITY"
        --entitlements "$ENTITLEMENTS_FILE"
        --options runtime
    )
    
    if [ "$SIGNING_TIMESTAMP" = "true" ]; then
        CODESIGN_ARGS+=(--timestamp)
    fi
    
    if [ -n "$SIGNING_KEYCHAIN" ]; then
        CODESIGN_ARGS+=(--keychain "$SIGNING_KEYCHAIN")
    fi
    
    if [ -n "$VERBOSE" ]; then
        CODESIGN_ARGS+=(--verbose)
    fi
    
    codesign "${CODESIGN_ARGS[@]}" "${DIST_DIR}/${PRODUCT_NAME}"

    # Verify signature
    codesign --verify --verbose=2 "${DIST_DIR}/${PRODUCT_NAME}"
    log_success "Code signing complete"
fi

# Version info embedded in binary via AppVersion.swift

# ═══════════════════════════════════════════════════════════════════════════
# PKG INSTALLER
# ═══════════════════════════════════════════════════════════════════════════

if [ "$SKIP_PKG" = false ]; then
    log_step "Creating PKG installer with .app bundle..."
    
    # ═══════════════════════════════════════════════════════════════════════════
    # CREATE APP BUNDLE STRUCTURE (like macadmins/outset)
    # ═══════════════════════════════════════════════════════════════════════════
    
    PACKAGE_ROOT="${OUTPUT_DIR}/package_root"
    rm -rf "$PACKAGE_ROOT"
    
    # App bundle structure — installed to /Applications/Utilities/
    APP_BUNDLE="${PACKAGE_ROOT}/Applications/Utilities/${APP_NAME}.app"
    APP_CONTENTS="${APP_BUNDLE}/Contents"
    APP_MACOS="${APP_CONTENTS}/MacOS"
    APP_RESOURCES="${APP_CONTENTS}/Resources"
    APP_LAUNCHDAEMONS="${APP_CONTENTS}/Library/LaunchDaemons"
    
    mkdir -p "$APP_MACOS"
    mkdir -p "$APP_RESOURCES"
    mkdir -p "$APP_LAUNCHDAEMONS"
    mkdir -p "$PACKAGE_ROOT/usr/local/reportmate"
    mkdir -p "$PACKAGE_ROOT/Library/Managed Reports/logs"
    mkdir -p "$PACKAGE_ROOT/etc/paths.d"

    # Put the app's executable on PATH, so `managedreportsrunner` runs the real
    # binary with no symlink or wrapper in between
    echo "/Applications/Utilities/Managed Reports Runner.app/Contents/MacOS" > "$PACKAGE_ROOT/etc/paths.d/reportmate"
    
    # The bundle's one Mach-O, CFBundleExecutable. Its arguments choose the
    # role: none opens the window, --helper serves the privileged XPC helper,
    # --appusage runs the usage watcher, anything else is the collector. One
    # executable is one row in Privacy & Security and one PPPC grant.
    cp "${DIST_DIR}/${PRODUCT_NAME}" "$APP_MACOS/${PRODUCT_NAME}"
    chmod 755 "$APP_MACOS/${PRODUCT_NAME}"
    log_success "App executable copied: Contents/MacOS/${PRODUCT_NAME}"

    # ═══════════════════════════════════════════════════════════════════════════
    # OSQUERY MACADMINS EXTENSION
    # ═══════════════════════════════════════════════════════════════════════════

    EXTENSION_SOURCE="${SCRIPT_DIR}/Sources/Resources/extensions/macadmins_extension.ext"
    if [ -f "$EXTENSION_SOURCE" ]; then
        log_info "Bundling macadmins osquery extension..."
        cp "$EXTENSION_SOURCE" "$PACKAGE_ROOT/usr/local/reportmate/"
        chmod 755 "$PACKAGE_ROOT/usr/local/reportmate/macadmins_extension.ext"
        log_success "Extension bundled: macadmins_extension.ext"

        # Re-sign the extension with hardened runtime so notarization passes.
        # The upstream macadmins binary lacks --options runtime (flags=0x0).
        if [ "$SIGN" = true ]; then
            EXT_CODESIGN_ARGS=(
                --force
                --sign "$SIGNING_IDENTITY_APP"
                --options runtime
            )
            if [ "$SIGNING_TIMESTAMP" = "true" ]; then
                EXT_CODESIGN_ARGS+=(--timestamp)
            fi
            if [ -n "$SIGNING_KEYCHAIN" ]; then
                EXT_CODESIGN_ARGS+=(--keychain "$SIGNING_KEYCHAIN")
            fi
            codesign "${EXT_CODESIGN_ARGS[@]}" \
                "$PACKAGE_ROOT/usr/local/reportmate/macadmins_extension.ext"
            log_success "Extension re-signed with hardened runtime"
        fi
    else
        log_warn "macadmins extension not found at: $EXTENSION_SOURCE"
        log_info "Download from: https://github.com/macadmins/osquery-extension/releases"
    fi

    # ═══════════════════════════════════════════════════════════════════════════
    # PPPC PROFILE TEMPLATE
    # ═══════════════════════════════════════════════════════════════════════════
    # Vendor-neutral sample profile granting FDA + SysAdminFiles to the three
    # binaries in the collection chain (runner, osqueryi, macadmins extension).
    # Shipped so admins can grab it from /Applications/Utilities/Managed Reports Runner.app/
    # Contents/Resources/profiles/ and adapt for their MDM.

    PPPC_SOURCE="${SCRIPT_DIR}/Sources/Resources/profiles/ReportMate-FullDiskAccess.mobileconfig"
    if [ -f "$PPPC_SOURCE" ]; then
        mkdir -p "$APP_RESOURCES/profiles"
        cp "$PPPC_SOURCE" "$APP_RESOURCES/profiles/ReportMate-FullDiskAccess.mobileconfig"
        log_success "PPPC profile template bundled: Contents/Resources/profiles/ReportMate-FullDiskAccess.mobileconfig"
    else
        log_warn "PPPC profile template not found at: $PPPC_SOURCE"
    fi

    # Create Info.plist for app bundle
    cat > "$APP_CONTENTS/Info.plist" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>${PRODUCT_NAME}</string>
    <key>CFBundleIconFile</key>
    <string>ReportMate</string>
    <key>CFBundleIconName</key>
    <string>ReportMate</string>
    <key>CFBundleIdentifier</key>
    <string>${BUNDLE_ID}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Managed Reports Runner</string>
    <key>CFBundleDisplayName</key>
    <string>Managed Reports Runner</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${MARKETING_VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${BUILD_NUMBER}</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHumanReadableCopyright</key>
    <string>Copyright 2025 ReportMate Contributors. All rights reserved.</string>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
</dict>
</plist>
EOF
    
    # Create PkgInfo
    echo "APPL????" > "$APP_CONTENTS/PkgInfo"
    
    # ═══════════════════════════════════════════════════════════════════════════
    # LAUNCHDAEMONS (embedded in the app bundle, registered with SMAppService)
    # ═══════════════════════════════════════════════════════════════════════════
    #
    # Each plist names the app's own executable through BundleProgram, relative
    # to the bundle, with a role or collector flag in ProgramArguments (whose
    # first element is argv[0]). The postinstall registers them all with
    # `managedreportsrunner --register-daemons`, so launchd attributes every job
    # to com.github.reportmate and nothing is copied to /Library/LaunchDaemons.
    # No job goes through /bin/sh: the calendar jobs spread themselves across
    # the fleet with the collector's --random-delay.

    # write_daemon_plist <label> <schedule-and-extra-keys-xml> <argument>...
    write_daemon_plist() {
        local label="$1" extra="$2"
        shift 2
        local args="        <string>${PRODUCT_NAME}</string>"
        local arg
        for arg in "$@"; do
            args="${args}
        <string>${arg}</string>"
        done
        cat > "$APP_LAUNCHDAEMONS/${label}.plist" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>${label}</string>
    <key>BundleProgram</key>
    <string>Contents/MacOS/${PRODUCT_NAME}</string>
    <key>ProgramArguments</key>
    <array>
${args}
    </array>
${extra}
    <key>AssociatedBundleIdentifiers</key>
    <string>${BUNDLE_ID}</string>
</dict>
</plist>
EOF
        plutil -lint -s "$APP_LAUNCHDAEMONS/${label}.plist" || { log_error "Invalid LaunchDaemon plist: ${label}"; exit 1; }
    }

    # Background jobs: a launchd log per label, a low priority and a PATH.
    background_keys() {
        cat << EOF
    <key>StandardOutPath</key>
    <string>/Library/Managed Reports/logs/launchd-$1.log</string>
    <key>StandardErrorPath</key>
    <string>/Library/Managed Reports/logs/launchd-$1.log</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    </dict>
    <key>Nice</key>
    <integer>10</integer>
    <key>ProcessType</key>
    <string>Background</string>
EOF
    }
    collector_keys() {
        background_keys "$1"
        cat << EOF
    <key>RunAtLoad</key>
    <false/>
    <key>AbandonProcessGroup</key>
    <true/>
EOF
    }

    # Hourly: security, network, management and a quick hardware snapshot
    write_daemon_plist com.github.reportmate.hourly "    <key>StartInterval</key>
    <integer>3600</integer>
$(collector_keys com.github.reportmate.hourly)" \
        --run-modules security,network,management,hardware --storage-mode quick

    # Four-hourly: applications, inventory, system, identity, peripherals
    write_daemon_plist com.github.reportmate.fourhourly "    <key>StartInterval</key>
    <integer>14400</integer>
$(collector_keys com.github.reportmate.fourhourly)" \
        --run-modules applications,inventory,system,identity,peripherals

    # Daily hardware deep scan, in the hour after 09:00. StartCalendarInterval
    # fires at the same instant on every Mac, so a fixed 09:00 would put the
    # whole fleet on the API in one minute; --random-delay spreads it over the
    # hour. The StartInterval jobs need no jitter: they count from daemon load,
    # which is boot time, already spread across the fleet.
    write_daemon_plist com.github.reportmate.daily "    <key>StartCalendarInterval</key>
    <dict>
        <key>Hour</key>
        <integer>9</integer>
        <key>Minute</key>
        <integer>0</integer>
    </dict>
$(collector_keys com.github.reportmate.daily)" \
        --run-modules hardware --storage-mode deep --random-delay 3540

    # All modules once a day, spread across the 04:00-06:00 window. Full
    # collection is expensive, so it must not drift into working hours on a
    # rolling StartInterval.
    write_daemon_plist com.github.reportmate.allmodules "    <key>StartCalendarInterval</key>
    <dict>
        <key>Hour</key>
        <integer>4</integer>
        <key>Minute</key>
        <integer>0</integer>
    </dict>
$(collector_keys com.github.reportmate.allmodules)" \
        --random-delay 7200

    # Installs: no schedule of its own. The Munki postflight kickstarts it so
    # the installs module runs under launchd instead of as a child of
    # managedsoftwareupdate: Munki's own daemons do not set AbandonProcessGroup,
    # so launchd kills everything in that process group the moment the Munki
    # run ends, and a nohup'd runner died before it could log a line.
    write_daemon_plist com.github.reportmate.installs "$(collector_keys com.github.reportmate.installs)" \
        --run-modules installs --force

    # App usage watcher: a persistent process recording app launches and quits
    write_daemon_plist com.github.reportmate.appusage "    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
$(background_keys com.github.reportmate.appusage)" \
        --appusage

    # Privileged helper: launchd starts it on demand when the window connects
    # to its Mach service. It accepts only this app's own signed executable.
    # Standard priority and no launchd log, as before: a run the window starts
    # through it should not be throttled.
    write_daemon_plist com.github.reportmate.helper "    <key>MachServices</key>
    <dict>
        <key>com.github.reportmate.helper</key>
        <true/>
    </dict>" \
        --helper

    log_success "LaunchDaemon plists created in Contents/Library/LaunchDaemons"

    # ═══════════════════════════════════════════════════════════════════════════
    # MODULE SCHEDULES CONFIGURATION
    # ═══════════════════════════════════════════════════════════════════════════
    
    cat > "$APP_RESOURCES/module-schedules.json" << 'EOF'
{
  "schedules": {
    "hourly": {
      "modules": ["security", "network", "management", "hardware"],
      "args": "--storage-mode quick",
      "interval_seconds": 3600,
      "launchd_label": "com.github.reportmate.hourly",
      "description": "Security monitoring + quick hardware snapshot (drive totals only)"
    },
    "fourhourly": {
      "modules": ["applications", "inventory", "system", "identity", "peripherals"],
      "interval_seconds": 14400,
      "launchd_label": "com.github.reportmate.fourhourly",
      "description": "Modules that change moderately - software, device info, and peripheral devices"
    },
    "daily": {
      "modules": ["hardware"],
      "args": "--storage-mode deep",
      "calendar_interval": {"hour": 9, "minute": 0},
      "launchd_label": "com.github.reportmate.daily",
      "description": "Full hardware deep-scan including directory-level storage analysis"
    },
    "allmodules": {
      "modules": "all",
      "calendar_interval": {"hour": 4, "minute": 0},
      "random_delay_seconds": 7200,
      "launchd_label": "com.github.reportmate.allmodules",
      "description": "Full collection of all modules once daily, spread randomly across the 04:00-06:00 maintenance window"
    }
  },
  "version": "1.0.0",
  "platform": "macOS"
}
EOF

    # ═══════════════════════════════════════════════════════════════════════════
    # APP ICON (Liquid Glass / Tahoe icon pipeline for macOS Sequoia+)
    # ═══════════════════════════════════════════════════════════════════════════

    ICON_SOURCE="${SCRIPT_DIR}/Resources/ReportMate.icon"
    ICON_BUILD_DIR="${BUILD_DIR}/actool-out"
    mkdir -p "$ICON_BUILD_DIR"

    if [ -d "$ICON_SOURCE" ]; then
        log_info "Compiling icon bundle with actool..."

        # actool compiles the .icon bundle (Icon Composer format) into:
        #   Assets.car  — Liquid Glass icon for macOS 26+
        #   ReportMate.icns — composited fallback for macOS 13–25
        # Icon directory must be the last argument (xcrun actool convention).
        xcrun actool \
            --compile "$ICON_BUILD_DIR" \
            --platform macosx \
            --minimum-deployment-target 14.0 \
            --app-icon "ReportMate" \
            --output-partial-info-plist "${ICON_BUILD_DIR}/partial-info.plist" \
            --warnings --errors \
            "$ICON_SOURCE" > "${ICON_BUILD_DIR}/actool.log" 2>&1 || true

        if [ -f "${ICON_BUILD_DIR}/Assets.car" ]; then
            cp "${ICON_BUILD_DIR}/Assets.car" "$APP_RESOURCES/Assets.car"
            log_success "Icon compiled: Assets.car"
        else
            log_error "actool did not produce Assets.car ($(xcrun actool --version 2>/dev/null | tr '\n' ' '))"
            cat "${ICON_BUILD_DIR}/actool.log" >&2
            exit 1
        fi

        # .icns fallback — composited by actool from the icon layers, not a raw layer PNG
        if [ -f "${ICON_BUILD_DIR}/ReportMate.icns" ]; then
            cp "${ICON_BUILD_DIR}/ReportMate.icns" "$APP_RESOURCES/ReportMate.icns"
            log_success "Icon compiled: ReportMate.icns (legacy fallback)"
        fi
    else
        log_error "Icon bundle not found at: ${ICON_SOURCE}"
        exit 1
    fi

    # NOTE: The preference plist is NOT included in the package payload.
    # Writing it here would cause pkg payload extraction to overwrite any
    # existing plist on disk (including ApiUrl set by a config package or MDM).
    # Instead, postinstall initialises defaults non-destructively (see below).

    # ═══════════════════════════════════════════════════════════════════════════
    # SIGN THE APP BUNDLE (if signing enabled)
    # ═══════════════════════════════════════════════════════════════════════════
    
    if [ "$SIGN" = true ]; then
        log_step "Signing app bundle..."
        
        SIGNING_IDENTITY="$SIGNING_IDENTITY_APP"
        if [ "$DISTRIBUTION" = true ]; then
            ENTITLEMENTS_FILE="${SCRIPT_DIR}/ReportMate-Distribution.entitlements"
            log_info "Signing app bundle for distribution"
        else
            ENTITLEMENTS_FILE="${SCRIPT_DIR}/ReportMate.entitlements"
            log_info "Signing app bundle for development"
        fi
        
        CODESIGN_ARGS=(
            --force
            --sign "$SIGNING_IDENTITY"
            --entitlements "$ENTITLEMENTS_FILE"
            --options runtime
        )
        
        if [ "$SIGNING_TIMESTAMP" = "true" ]; then
            CODESIGN_ARGS+=(--timestamp)
        fi
        
        if [ -n "$SIGNING_KEYCHAIN" ]; then
            CODESIGN_ARGS+=(--keychain "$SIGNING_KEYCHAIN")
        fi
        
        if [ -n "$VERBOSE" ]; then
            CODESIGN_ARGS+=(--verbose)
        fi
        
        # Sign the one executable, then the bundle (which seals the plists)
        codesign "${CODESIGN_ARGS[@]}" "$APP_MACOS/${PRODUCT_NAME}"

        # Sign the app bundle
        codesign "${CODESIGN_ARGS[@]}" --deep "$APP_BUNDLE"
        
        # Verify
        codesign --verify --verbose=2 "$APP_BUNDLE"
        log_success "App bundle signed"
    fi

    # Copy scripts from packages/client/Scripts (new location) or build/pkg/scripts (legacy)
    SCRIPTS_DIR="${OUTPUT_DIR}/scripts"
    rm -rf "$SCRIPTS_DIR"
    mkdir -p "$SCRIPTS_DIR"
    
    # Use new packages/client/Scripts if available, otherwise fall back to legacy
    PKG_SCRIPTS_DIR="${SCRIPT_DIR}/packages/client/Scripts"
    if [ -d "$PKG_SCRIPTS_DIR" ]; then
        log_info "Using packages/client/Scripts for installer scripts"
        for script in "$PKG_SCRIPTS_DIR/"*; do
            if [ -f "$script" ]; then
                script_name=$(basename "$script")
                if [ "$script_name" = "managedreportsrunner" ]; then
                    continue  # Skip the wrapper script
                fi
                cp "$script" "$SCRIPTS_DIR/$script_name"
                chmod +x "$SCRIPTS_DIR/$script_name"
            fi
        done
    elif [ -d "${PKG_DIR}/scripts" ]; then
        # Legacy: Load .env file if it exists for variable substitution
        if [ -f "${PKG_DIR}/.env" ]; then
            log_info "Loading environment from ${PKG_DIR}/.env"
            set -a
            source "${PKG_DIR}/.env"
            set +a
        fi
        
        SUBST_VARS='${REPORTMATE_CUSTOM_DOMAIN_NAME} ${REPORTMATE_CLIENT_PASSPHRASE} ${REPORTMATE_VERSION}'
        
        for script in "${PKG_DIR}/scripts/"*; do
            if [ -f "$script" ] && [ "$(basename "$script")" != "README.md" ]; then
                script_name=$(basename "$script")
                envsubst "$SUBST_VARS" < "$script" > "$SCRIPTS_DIR/$script_name"
                chmod +x "$SCRIPTS_DIR/$script_name"
            fi
        done
    else
        # Create default postinstall script
        log_info "Creating default postinstall script"
        cat > "$SCRIPTS_DIR/postinstall" << 'POSTINSTALL_SCRIPT'
#!/bin/zsh
# ReportMate Postinstall
LD_ROOT="/Library/LaunchDaemons"
APP_PATH="/Applications/Utilities/Managed Reports Runner.app"
APP_ROOT="${APP_PATH}/Contents"
LOG_DIR="/Library/Managed Reports/logs"

log_message() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1"; }

log_message "Starting ReportMate postinstall..."

mkdir -p "$LOG_DIR"
chmod 755 "$LOG_DIR"

# Earlier releases let launchd append every run's stdout to these files and
# nothing ever rotated them. The client now writes its own daily-rolled
# reportmate.log, so the legacy files only occupy disk. Remove them once.
for legacy in reportmate-hourly reportmate-4hourly reportmate-fourhourly reportmate-daily \
              reportmate-allmodules reportmate-boot reportmate-firstrun \
              munki-postflight reportmate-munki-postflight; do
    for suffix in .log .error.log; do
        if [ -f "${LOG_DIR}/${legacy}${suffix}" ]; then
            log_message "Removing legacy log ${legacy}${suffix}"
            rm -f "${LOG_DIR}/${legacy}${suffix}"
        fi
    done
done

# ═══════════════════════════════════════════════════════════════════════════
# INSTALL OSQUERY IF MISSING
# ═══════════════════════════════════════════════════════════════════════════

OSQUERY_PATH="/usr/local/bin/osqueryi"
OSQUERY_VERSION="5.21.0"  # Pin to known compatible version with macadmins extension
OSQUERY_APP_BIN="/opt/osquery/lib/osquery.app/Contents/MacOS/osqueryd"

# ReportMate uses whatever osquery the device already has and never changes it. Another
# tool may own an osquery.app elsewhere under /opt, and installing the osquery pkg over it
# would make Installer relocate the new bundle on top of that copy. The client finds a
# runnable copy on its own (link, intended location, or any osquery.app under /opt), so
# the pkg is installed only when no osquery.app exists at all.
find_osquery() {
    if [ -x "$OSQUERY_PATH" ]; then echo "$OSQUERY_PATH"; return 0; fi
    if [ -x "$OSQUERY_APP_BIN" ]; then echo "$OSQUERY_APP_BIN"; return 0; fi
    /usr/bin/find /opt -maxdepth 7 -type d -name osquery.app -prune 2>/dev/null | head -n 1
}

EXISTING_OSQUERY=$(find_osquery)
if [ -z "$EXISTING_OSQUERY" ]; then
    log_message "osquery not found, installing..."

    # Determine architecture
    ARCH=$(uname -m)
    if [ "$ARCH" = "arm64" ]; then
        PKG_URL="https://github.com/osquery/osquery/releases/download/${OSQUERY_VERSION}/osquery-${OSQUERY_VERSION}.pkg"
    else
        PKG_URL="https://github.com/osquery/osquery/releases/download/${OSQUERY_VERSION}/osquery-${OSQUERY_VERSION}.pkg"
    fi

    TEMP_PKG="/tmp/osquery-${OSQUERY_VERSION}.pkg"

    log_message "Downloading osquery ${OSQUERY_VERSION}..."
    if /usr/bin/curl -L -s -o "$TEMP_PKG" "$PKG_URL"; then
        log_message "Installing osquery..."
        if /usr/sbin/installer -pkg "$TEMP_PKG" -target / >/dev/null 2>&1; then
            log_message "osquery installed successfully"
        else
            log_message "WARNING: osquery installation failed"
        fi
        rm -f "$TEMP_PKG"
    else
        log_message "WARNING: Failed to download osquery"
    fi
else
    log_message "osquery already present at $EXISTING_OSQUERY; leaving it as is"
fi

# Make the extension executable
chmod 755 /usr/local/reportmate/macadmins_extension.ext 2>/dev/null

# ═══════════════════════════════════════════════════════════════════════════
# CLEAN UP OLD APP LOCATION AND DUPLICATE COPIES
# ═══════════════════════════════════════════════════════════════════════════
# Previously the app lived in /usr/local/reportmate/ReportMate.app.
# Remove the old bundle and any numbered copies (ReportMate-N.localized)
# that macOS Installer may have created during past upgrades.

OLD_APP="/usr/local/reportmate/ReportMate.app"
if [ -d "$OLD_APP" ]; then
    log_message "Removing old app bundle at ${OLD_APP}"
    rm -rf "$OLD_APP"
fi

# Remove the pre-rename bundle from /Applications/Utilities
if [ -d "/Applications/Utilities/ReportMate.app" ]; then
    log_message "Removing old app bundle at /Applications/Utilities/ReportMate.app"
    rm -rf "/Applications/Utilities/ReportMate.app"
fi

# Remove numbered duplicates created by macOS Installer relocation
setopt NULL_GLOB 2>/dev/null
for dup in /usr/local/reportmate/ReportMate-*.localized; do
    if [ -e "$dup" ]; then
        log_message "Removing duplicate: $dup"
        rm -rf "$dup"
    fi
done
unsetopt NULL_GLOB 2>/dev/null

# Register app bundle at new location
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister "${APP_PATH}"

# ═══════════════════════════════════════════════════════════════════════════
# ONE EXECUTABLE, NO SYMLINKS
# ═══════════════════════════════════════════════════════════════════════════
# Contents/MacOS/managedreportsrunner is the bundle's only Mach-O. Remove what
# earlier layouts left behind: the separate GUI and helper binaries (extra files
# in Contents/MacOS also break the bundle's seal), the PATH symlink and wrapper,
# and the standalone usage watcher.
RUNNER="${APP_ROOT}/MacOS/managedreportsrunner"
for retired in "${APP_ROOT}/MacOS/ReportMateApp" "${APP_ROOT}/MacOS/ReportMateHelper" \
               /usr/local/bin/managedreportsrunner \
               /usr/local/reportmate/managedreportsrunner \
               /usr/local/reportmate/reportmate-appusage; do
    if [ -e "$retired" ] || [ -L "$retired" ]; then
        log_message "Removing retired ${retired}"
        rm -f "$retired"
    fi
done

# ═══════════════════════════════════════════════════════════════════════════
# LAUNCHDAEMONS (registered from the app bundle with SMAppService)
# ═══════════════════════════════════════════════════════════════════════════
LABELS=(
    com.github.reportmate.hourly
    com.github.reportmate.fourhourly
    com.github.reportmate.daily
    com.github.reportmate.allmodules
    com.github.reportmate.installs
    com.github.reportmate.appusage
    com.github.reportmate.helper
)

# Earlier releases copied the plists to /Library/LaunchDaemons. A job loaded
# from there under the same label would shadow the registered one, so unload
# and delete every copy (boot removed 2026.02, 12hourly renamed 2026.02).
for label in com.github.reportmate com.github.reportmate.boot com.github.reportmate.12hourly ${LABELS}; do
    if [ -e "${LD_ROOT}/${label}.plist" ]; then
        log_message "Removing legacy daemon: ${label}.plist"
        /bin/launchctl bootout system "${LD_ROOT}/${label}.plist" 2>/dev/null
        rm -f "${LD_ROOT}/${label}.plist"
    fi
done

# A `launchctl disable` is recorded in launchd's own override database
# (/var/db/com.apple.xpc.launchd/disabled.plist), keyed by label, and outlives
# the plist. Anyone who ever disabled a daemon to chase a performance problem
# would silently never get it back, so clear the override before registering.
for label in ${LABELS}; do
    /bin/launchctl enable "system/${label}" 2>/dev/null
done

daemon_ready() {
    local label="$1" source="${APP_ROOT}/Library/LaunchDaemons/$1.plist"
    local job executable definition expected actual
    job=$(/bin/launchctl print "system/$label" 2>/dev/null) || return 1
    if [[ "$job" == *"program = $RUNNER"$'\n'* ]]; then
        executable="$RUNNER"
    elif [[ "$job" == *"program identifier = Contents/MacOS/managedreportsrunner (mode:"* &&
            "$job" == *"parent bundle identifier = com.github.reportmate"$'\n'* ]]; then
        executable=managedreportsrunner
    else
        return 1
    fi

    definition=$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments' "$source") || return 1
    expected=$(printf '%s\n' "$definition" | /usr/bin/awk -v executable="$executable" '
        /^    / { if (++count == 1) print executable; else print substr($0, 5) }
        END { if (count == 0) exit 1 }
    ') || return 1
    actual=$(printf '%s\n' "$job" | /usr/bin/awk '
        /^\targuments = [{]$/ { arguments = 1; next }
        arguments && /^\t\t/ { print substr($0, 3); next }
        arguments { exit }
    ')
    [[ "$actual" == "$expected" ]]
}

log_daemon_state() {
    local label="$1" job
    if job=$(/bin/launchctl print "system/$label" 2>&1); then
        printf '%s\n' "$job" | /usr/bin/awk -v label="$label" '
            /^\t(state|program|program identifier|parent bundle identifier|last exit code) = / {
                print label ": " substr($0, 2)
            }
        '
    else
        log_message "$label: launchctl print: $job"
    fi
}

# Recover a missing label with the same app-bundled definition as a regular
# system LaunchDaemon. Do not replace any jobs already loaded from the bundle.
recover_daemon() {
    local label="$1" source="${APP_ROOT}/Library/LaunchDaemons/$1.plist"
    local destination="${LD_ROOT}/$1.plist" stage attempt output
    [[ "$(/usr/libexec/PlistBuddy -c 'Print :Label' "$source")" == "$label" &&
       "$(/usr/libexec/PlistBuddy -c 'Print :BundleProgram' "$source")" == Contents/MacOS/managedreportsrunner ]] || return 1
    stage=$(/usr/bin/mktemp -d "${LD_ROOT}/.reportmate.XXXXXX") || return 1
    if ! /bin/cp "$source" "$stage/job.plist" ||
       ! /usr/libexec/PlistBuddy -c 'Delete :BundleProgram' "$stage/job.plist" ||
       ! /usr/libexec/PlistBuddy -c "Set :ProgramArguments:0 $RUNNER" "$stage/job.plist" ||
       ! /usr/bin/plutil -lint "$stage/job.plist" >/dev/null ||
       ! /usr/sbin/chown root:wheel "$stage/job.plist" ||
       ! /bin/chmod 644 "$stage/job.plist" ||
       ! /bin/mv -f "$stage/job.plist" "$destination"; then
        [[ ! -f "$stage/job.plist" ]] || /bin/rm "$stage/job.plist"
        /bin/rmdir "$stage"
        return 1
    fi
    /bin/rmdir "$stage"

    /bin/launchctl bootout "system/$label" 2>/dev/null || true
    for attempt in {1..10}; do
        output=$(/bin/launchctl bootstrap system "$destination" 2>&1)
        if daemon_ready "$label"; then
            log_message "Recovered $label from the bundled job definition"
            return 0
        fi
        log_message "$label: recovery attempt $attempt did not load the job: $output"
        if (( attempt < 10 )); then /bin/sleep 1; fi
    done
    return 1
}

registration_output=$("$RUNNER" --register-daemons 2>&1)
registration_status=$?
if [[ -n "$registration_output" ]]; then
    printf '%s\n' "$registration_output"
fi
# Approval is an operator decision. A waiting job must not be installed by a
# different mechanism that would avoid that decision.
if [[ "$registration_output" == *"waiting for approval in Login Items"* ]]; then
    log_message "ERROR: ReportMate LaunchDaemons require Login Items approval"
    exit 1
fi
if (( registration_status != 0 )); then
    log_message "Bundled registration returned status $registration_status; checking each launchd job"
fi

unavailable=()
for label in ${LABELS}; do
    if ! daemon_ready "$label"; then
        log_daemon_state "$label"
        if ! recover_daemon "$label"; then
            log_daemon_state "$label"
            unavailable+=("$label")
        fi
    fi
done
if (( ${#unavailable[@]} > 0 )); then
    log_message "ERROR: Required ReportMate LaunchDaemons are unavailable: ${unavailable[*]}"
    exit 1
fi
log_message "Verified all ${#LABELS[@]} ReportMate LaunchDaemons"

# PATH entry: the app's own executable, with no symlink or wrapper in between
echo "${APP_ROOT}/MacOS" > /etc/paths.d/reportmate 2>/dev/null

# ═══════════════════════════════════════════════════════════════════════════
# MUNKI POSTFLIGHT INTEGRATION
# ═══════════════════════════════════════════════════════════════════════════
# Install wrapper postflight that implements postflight.d/ directory support
# This allows both MunkiReport and ReportMate to run after Munki updates

MUNKI_DIR="/usr/local/munki"
POSTFLIGHT_D="${MUNKI_DIR}/postflight.d"
POSTFLIGHT="${MUNKI_DIR}/postflight"

# Only install if Munki is present
if [ -d "$MUNKI_DIR" ]; then
    log_message "Munki detected, installing postflight integration..."
    
    # Create postflight.d directory
    mkdir -p "$POSTFLIGHT_D"
    chmod 755 "$POSTFLIGHT_D"

    # Remove any stale wrapper copies that previous installs may have left in postflight.d/.
    # Old versions used "00-original.sh" or "original.sh" as the fallback backup name, which
    # means the wrapper itself could end up inside the directory it orchestrates — causing
    # an infinite loop (wrapper → runs postflight.d/ → runs itself → ...).
    for stale in "${POSTFLIGHT_D}/00-original.sh" "${POSTFLIGHT_D}/original.sh"; do
        if [ -f "$stale" ] && grep -q "Deployed by: ReportMate macOS Client" "$stale" 2>/dev/null; then
            log_message "Removing stale wrapper copy from postflight.d/: $(basename $stale)"
            rm -f "$stale"
        fi
    done

    is_ours() { grep -q "Deployed by: ReportMate macOS Client" "$1" 2>/dev/null; }

    # Some tools (Zentral, Sal) put a runner in the postflight slot that executes
    # everything in postflight.d/ itself.
    is_runner() { [ -f "$1" ] && ! is_ours "$1" && grep -q "postflight\.d" "$1" 2>/dev/null; }

    # Earlier versions moved such a runner into postflight.d/, where it runs
    # itself without end. Put it back, or set it aside if the slot is taken.
    for name in munkireport.sh sal.sh original.sh 00-original.sh; do
        moved="${POSTFLIGHT_D}/${name}"
        is_runner "$moved" || continue
        if [ ! -f "$POSTFLIGHT" ] || is_ours "$POSTFLIGHT"; then
            log_message "Moving the postflight runner back from postflight.d/${name}"
            mv -f "$moved" "$POSTFLIGHT"
        else
            log_message "Setting aside the extra postflight runner postflight.d/${name}"
            mv -f "$moved" "${MUNKI_DIR}/postflight-${name}.disabled"
        fi
    done

    # Backup existing postflight if it exists and isn't our wrapper or a runner
    if [ -f "$POSTFLIGHT" ] && ! is_runner "$POSTFLIGHT"; then
        if ! grep -q "Deployed by: ReportMate macOS Client" "$POSTFLIGHT" 2>/dev/null; then
            # Identify what owns the existing postflight for an informative backup name
            if grep -qi "munkireport" "$POSTFLIGHT" 2>/dev/null; then
                BACKUP_NAME="munkireport.sh"
            elif grep -qi "sal-submit\|/sal/" "$POSTFLIGHT" 2>/dev/null; then
                BACKUP_NAME="sal.sh"
            else
                BACKUP_NAME="original.sh"
            fi
            # Only backup if we're not about to overwrite an existing same-named file
            # (i.e., a previous backup from an earlier install is already in place)
            if [ ! -f "${POSTFLIGHT_D}/${BACKUP_NAME}" ]; then
                log_message "Backing up existing postflight to postflight.d/${BACKUP_NAME}"
                mv "$POSTFLIGHT" "${POSTFLIGHT_D}/${BACKUP_NAME}"
                chmod 755 "${POSTFLIGHT_D}/${BACKUP_NAME}"
            else
                log_message "postflight.d/${BACKUP_NAME} already exists, removing superseded postflight"
                rm -f "$POSTFLIGHT"
            fi
        fi
    fi
    
    # Write the wrapper postflight (implements .d/ directory iteration). The
    # scripts are emitted here rather than copied from the app bundle so the
    # package can always recreate the hook -- a receipt says nothing about a
    # script-authored file, and the hook has been lost to other packages' cleanups.
    # A runner that is already there does the same job, so it stays as it is.
    if is_runner "$POSTFLIGHT"; then
        log_message "Keeping the existing postflight, which runs postflight.d/ itself"
    else
    log_message "Installing postflight wrapper..."
    cat > "$POSTFLIGHT" << 'WRAPPER_EOF'
#!/bin/bash
# ReportMate postflight wrapper
# Deployed by: ReportMate macOS Client
#
# Munki honours a single /usr/local/munki/postflight. This wrapper runs every
# executable in /usr/local/munki/postflight.d/ in name order, passing Munki's
# runtype through, so several tools can share the slot (10-munkireport.sh,
# reportmate.sh, ...). One script failing never stops the others.

RUNTYPE="${1:-}"
POSTFLIGHT_D="/usr/local/munki/postflight.d"
LOG_DIR="/Library/Managed Reports/logs"
LOG="${LOG_DIR}/reportmate-postflight.log"
mkdir -p "$LOG_DIR" 2>/dev/null

# Same rules as the client's own log: roll on the first write of a new local
# day to reportmate-postflight-YYYY-MM-DD.log and keep the newest 30 days.
roll_log() {
    [ -s "$LOG" ] || return 0
    local last today rolled
    last=$(/usr/bin/stat -f '%Sm' -t '%Y-%m-%d' "$LOG" 2>/dev/null) || return 0
    today=$(date '+%Y-%m-%d')
    [[ "$last" < "$today" ]] || return 0
    rolled="${LOG_DIR}/reportmate-postflight-${last}.log"
    if [ -e "$rolled" ]; then
        cat "$LOG" >> "$rolled" 2>/dev/null && rm -f "$LOG"
    else
        mv "$LOG" "$rolled" 2>/dev/null
    fi
    ls -1 "${LOG_DIR}"/reportmate-postflight-????-??-??.log 2>/dev/null | sort -r | tail -n +31 | \
        while IFS= read -r old; do rm -f "$old"; done
}
roll_log
log() {
    local level="$1"; shift
    printf '[%s] %-5s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$level" "$*" >> "$LOG" 2>/dev/null
}

log INFO "Munki postflight started (runtype: ${RUNTYPE:-none})"
if [ ! -d "$POSTFLIGHT_D" ]; then
    log INFO "No postflight.d directory; nothing to run"
    exit 0
fi

count=0
for script in "$POSTFLIGHT_D"/*; do
    [ -f "$script" ] || continue
    name=$(basename "$script")
    case "$name" in .*) continue ;; esac
    if [ ! -x "$script" ]; then
        log WARN "Skipping non-executable: $name"
        continue
    fi
    # A copy of this wrapper inside the directory it orchestrates would recurse forever
    if grep -q "ReportMate postflight wrapper" "$script" 2>/dev/null; then
        log WARN "Skipping wrapper copy: $name"
        continue
    fi
    count=$((count + 1))
    log INFO "Running: $name"
    # Child output is folded into this log line by line so one grammar survives.
    "$script" "$RUNTYPE" 2>&1 | while IFS= read -r line; do log INFO "  $name: $line"; done
    rc=${PIPESTATUS[0]}
    if [ "$rc" -eq 0 ]; then
        log INFO "  $name completed successfully"
    else
        log ERROR "  $name exited $rc (continuing)"
    fi
done
log INFO "Munki postflight completed ($count script(s))"
exit 0
WRAPPER_EOF
    chmod 755 "$POSTFLIGHT"
    chown root:wheel "$POSTFLIGHT"
    fi

    # Write the ReportMate postflight.d script: collect and transmit the installs
    # module after every Munki run. This is the only scheduled path for installs.
    log_message "Installing ReportMate postflight script..."
    cat > "${POSTFLIGHT_D}/reportmate.sh" << 'REPORTMATE_EOF'
#!/bin/bash
# ReportMate installs-module postflight
# Deployed by: ReportMate macOS Client
#
# Runs after every managedsoftwareupdate so the installs module reflects the run
# that just finished. Invoked by the postflight wrapper with Munki's runtype.

RUNNER="/Applications/Utilities/Managed Reports Runner.app/Contents/MacOS/managedreportsrunner"
LOG_DIR="/Library/Managed Reports/logs"
LOG="${LOG_DIR}/reportmate-postflight.log"
mkdir -p "$LOG_DIR" 2>/dev/null
log() {
    local level="$1"; shift
    printf '[%s] %-5s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$level" "$*" >> "$LOG" 2>/dev/null
}

log INFO "Munki run finished (runtype: ${1:-none}); collecting installs"
if [ -x "$RUNNER" ]; then
    # Munki gives a postflight 60 seconds, and launchd kills managedsoftwareupdate's
    # whole process group when the run ends (Munki's daemons do not set
    # AbandonProcessGroup), so a child started here cannot outlive the run.
    # Hand the collection to launchd instead: the installs daemon has no schedule
    # of its own and runs --run-modules installs --force when kickstarted.
    if /bin/launchctl kickstart -k system/com.github.reportmate.installs 2>/dev/null; then
        log INFO "installs module kickstarted via launchd (com.github.reportmate.installs)"
    else
        log ERROR "launchctl kickstart of com.github.reportmate.installs failed; running inline"
        "$RUNNER" --run-modules installs --force >/dev/null 2>&1
        log INFO "installs module exited $?"
    fi
else
    log ERROR "managedreportsrunner not found; skipping"
fi
exit 0
REPORTMATE_EOF
    chmod 755 "${POSTFLIGHT_D}/reportmate.sh"
    chown root:wheel "${POSTFLIGHT_D}/reportmate.sh"

    log_message "Munki postflight integration installed"
else
    log_message "Munki not detected, skipping postflight integration"
fi

# ═══════════════════════════════════════════════════════════════════════════
# INITIALIZE PREFERENCE DEFAULTS
# Only writes keys that do not already exist, so any ApiUrl (or other value)
# set by an MDM profile or a config package is never overwritten on upgrade.
# ═══════════════════════════════════════════════════════════════════════════
PLIST_DOMAIN="/Library/Preferences/com.github.reportmate"
plist_set_if_missing() {
    local key="$1"; shift
    /usr/bin/defaults read "$PLIST_DOMAIN" "$key" &>/dev/null 2>&1 || \
        /usr/bin/defaults write "$PLIST_DOMAIN" "$key" "$@"
}
plist_set_if_missing CollectionInterval -integer 3600
plist_set_if_missing LogLevel -string info
plist_set_if_missing OsqueryPath -string /usr/local/bin/osqueryi
plist_set_if_missing OsqueryExtensionPath -string /usr/local/reportmate/macadmins_extension.ext
plist_set_if_missing ExtensionEnabled -bool true
plist_set_if_missing ValidateSSL -bool true
plist_set_if_missing Timeout -integer 300
plist_set_if_missing EnabledModules -array installs applications system management identity hardware peripherals security network inventory
POSTINSTALL_SCRIPT

        # If --api-url was given at build time, append it as a non-destructive
        # defaults write so it only lands on a fresh install (no plist yet).
        # It goes in before the initial run below, which reads it.
        if [ -n "$API_URL" ]; then
            printf 'plist_set_if_missing ApiUrl -string "%s"\n' "${API_URL}" >> "$SCRIPTS_DIR/postinstall"
        fi

        cat >> "$SCRIPTS_DIR/postinstall" << 'POSTINSTALL_RUN'

# Initial run, backgrounded so the installer does not wait on it. A hello
# check-in first, so the device appears in ReportMate within seconds; then one
# forced collection of every enabled module, so a Mac shelved straight after
# enrolment still has identity and logged-in user data as of install.
# Quick storage keeps that run short; the daily deep task does the full walk.
# The client writes its own log; nothing here needs capturing.
log_message "Running initial check-in, then a full collection..."
nohup /bin/sh -c '
    "$1" --hello
    exec "$1" --force --storage-mode quick
' sh "$RUNNER" >/dev/null 2>&1 &
disown

log_message "ReportMate postinstall complete."
exit 0
POSTINSTALL_RUN

        chmod +x "$SCRIPTS_DIR/postinstall"
        
        # Create preinstall
        cat > "$SCRIPTS_DIR/preinstall" << 'PREINSTALL_SCRIPT'
#!/bin/zsh
# ReportMate Preinstall

log_message() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1"; }
log_message "Starting ReportMate preinstall..."

# Job teardown and registration happen together in postinstall. An upgrade
# that fails before postinstall leaves the previous registrations in place.

pkill -f "managedreportsrunner" 2>/dev/null || true
pkill -f "reportmate-appusage" 2>/dev/null || true

# Remove old app bundle from legacy location and any numbered duplicates
# that macOS Installer may have created during past upgrades.
OLD_APP="/usr/local/reportmate/ReportMate.app"
if [ -d "$OLD_APP" ]; then
    log_message "Removing old app bundle at ${OLD_APP}"
    rm -rf "$OLD_APP"
fi

# Remove the pre-rename bundle from /Applications/Utilities
if [ -d "/Applications/Utilities/ReportMate.app" ]; then
    log_message "Removing old app bundle at /Applications/Utilities/ReportMate.app"
    rm -rf "/Applications/Utilities/ReportMate.app"
fi
setopt NULL_GLOB 2>/dev/null
for dup in /usr/local/reportmate/ReportMate-*.localized; do
    [ -e "$dup" ] && { log_message "Removing duplicate: $dup"; rm -rf "$dup"; }
done
unsetopt NULL_GLOB 2>/dev/null

log_message "ReportMate preinstall complete."
exit 0
PREINSTALL_SCRIPT
        chmod +x "$SCRIPTS_DIR/preinstall"
    fi
    
    # Create component plist to prevent bundle relocation
    COMPONENT_PLIST="${OUTPUT_DIR}/component.plist"
    cat > "$COMPONENT_PLIST" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<array>
    <dict>
        <key>BundleHasStrictIdentifier</key>
        <true/>
        <key>BundleIsRelocatable</key>
        <false/>
        <key>BundleIsVersionChecked</key>
        <false/>
        <key>BundleOverwriteAction</key>
        <string>upgrade</string>
        <key>RootRelativeBundlePath</key>
        <string>Applications/Utilities/Managed Reports Runner.app</string>
    </dict>
</array>
</plist>
EOF
    
    # Build PKG
    PKG_NAME="ReportMate-${VERSION}.pkg"
    
    pkgbuild --root "${PACKAGE_ROOT}" \
             --identifier "${PKG_IDENTIFIER}" \
             --version "${VERSION}" \
             --install-location "/" \
             --scripts "${SCRIPTS_DIR}" \
             --component-plist "${COMPONENT_PLIST}" \
             "${DIST_DIR}/${PKG_NAME}"
    
    log_success "PKG created: ${DIST_DIR}/${PKG_NAME}"
    
    # Sign the PKG if distribution
    if [ "$DISTRIBUTION" = true ] && [ "$SIGN" = true ]; then
        log_step "Signing PKG for distribution..."
        
        # Validate installer signing identity is provided
        if [ -z "$SIGNING_IDENTITY_INSTALLER" ]; then
            log_error "SIGNING_IDENTITY_INSTALLER not set. Please configure in .env or export it."
            exit 1
        fi
        
        SIGNED_PKG="${DIST_DIR}/ReportMate-${VERSION}-signed.pkg"
        
        PRODUCTSIGN_ARGS=(
            --sign "$SIGNING_IDENTITY_INSTALLER"
        )
        
        if [ "$SIGNING_TIMESTAMP" = "true" ]; then
            PRODUCTSIGN_ARGS+=(--timestamp)
        fi
        
        if [ -n "$SIGNING_KEYCHAIN" ]; then
            PRODUCTSIGN_ARGS+=(--keychain "$SIGNING_KEYCHAIN")
        fi
        
        productsign "${PRODUCTSIGN_ARGS[@]}" \
            "${DIST_DIR}/${PKG_NAME}" \
            "${SIGNED_PKG}"
        
        mv "${SIGNED_PKG}" "${DIST_DIR}/${PKG_NAME}"
        log_success "PKG signed with: ${SIGNING_IDENTITY_INSTALLER}"
    fi
fi

# ═══════════════════════════════════════════════════════════════════════════
# NOTARIZATION
# ═══════════════════════════════════════════════════════════════════════════

if [ "$NOTARIZE" = true ] && [ "$SKIP_PKG" = false ]; then
    log_step "Submitting for notarization..."
    
    # Prefer a stored keychain profile. An app-specific password kept in .env is
    # revoked whenever the Apple ID's password changes, and notarytool reports
    # that as a bare "HTTP 401 ... not allowed for primary authentication" with
    # no hint that the credential is simply dead. A keychain profile is
    # validated once at creation and does not have to sit in a file.
    if [ -n "$NOTARIZATION_KEYCHAIN_PROFILE" ]; then
        NOTARY_AUTH=(--keychain-profile "$NOTARIZATION_KEYCHAIN_PROFILE")
        log_info "Notarizing with keychain profile: $NOTARIZATION_KEYCHAIN_PROFILE"
    elif [ -n "$NOTARIZATION_APPLE_ID" ] && [ -n "$NOTARIZATION_PASSWORD" ] && [ -n "$TEAM_ID" ]; then
        NOTARY_AUTH=(--apple-id "$NOTARIZATION_APPLE_ID" --password "$NOTARIZATION_PASSWORD" --team-id "$TEAM_ID")
        log_info "Notarizing with Apple ID: $NOTARIZATION_APPLE_ID"
    else
        log_error "Notarization credentials not set. Configure either in .env:"
        log_info "  NOTARIZATION_KEYCHAIN_PROFILE=\"notarization_credentials\"   (preferred)"
        log_info ""
        log_info "  created once with:"
        log_info "    xcrun notarytool store-credentials \"notarization_credentials\" \\\\"
        log_info "      --apple-id \"your@email.com\" --team-id \"XXXXXXXXXX\" --password \"xxxx-xxxx-xxxx-xxxx\""
        log_info ""
        log_info "  or the legacy form:"
        log_info "  NOTARIZATION_APPLE_ID=\"your@email.com\""
        log_info "  NOTARIZATION_PASSWORD=\"xxxx-xxxx-xxxx-xxxx\""
        log_info "  TEAM_ID=\"XXXXXXXXXX\""
        log_info ""
        log_info "Generate app-specific password at: https://appleid.apple.com/account/manage"
        exit 1
    fi

    PKG_PATH="${DIST_DIR}/ReportMate-${VERSION}.pkg"
    
    NOTARYTOOL_ARGS=("${NOTARY_AUTH[@]}" --wait)
    
    NOTARY_OUTPUT=$(xcrun notarytool submit "$PKG_PATH" "${NOTARYTOOL_ARGS[@]}" 2>&1)
    
    if echo "$NOTARY_OUTPUT" | grep -q "status: Accepted"; then
        log_success "Notarization accepted!"
        
        log_step "Stapling ticket..."
        xcrun stapler staple "$PKG_PATH"
        
        # Verify
        xcrun stapler validate "$PKG_PATH"
        log_success "Stapling complete"
    else
        log_error "Notarization failed"
        echo "$NOTARY_OUTPUT"
        SUBMISSION_ID=$(echo "$NOTARY_OUTPUT" | grep "id:" | head -1 | awk '{print $2}')
        if [ -n "$SUBMISSION_ID" ]; then
            log_info "Getting detailed log..."
            xcrun notarytool log "$SUBMISSION_ID" "${NOTARY_AUTH[@]}"
        fi
        exit 1
    fi
fi

# ═══════════════════════════════════════════════════════════════════════════
# ZIP PACKAGE
# ═══════════════════════════════════════════════════════════════════════════

if [ "$SKIP_ZIP" = false ]; then
    log_step "Creating ZIP package..."
    
    ZIP_NAME="ReportMate-${VERSION}.zip"
    
    cd "${DIST_DIR}"
    zip -r "${ZIP_NAME}" "${PRODUCT_NAME}"
    cd "${SCRIPT_DIR}"
    
    log_success "ZIP created: ${DIST_DIR}/${ZIP_NAME}"
fi

# ═══════════════════════════════════════════════════════════════════════════
# DMG IMAGE
# ═══════════════════════════════════════════════════════════════════════════

if [ "$SKIP_DMG" = false ] && command -v hdiutil &> /dev/null; then
    log_step "Creating DMG disk image..."
    
    DMG_NAME="ReportMate-${VERSION}.dmg"
    DMG_DIR="${OUTPUT_DIR}/dmg"
    
    rm -rf "$DMG_DIR"
    mkdir -p "$DMG_DIR/ReportMate"
    
    cp "${DIST_DIR}/${PRODUCT_NAME}" "$DMG_DIR/ReportMate/"
    
    # Create install script
    cat > "$DMG_DIR/Install.sh" << 'EOF'
#!/bin/bash
echo "Installing ReportMate..."
sudo mkdir -p /usr/local/reportmate
sudo cp -R "ReportMate/"* /usr/local/reportmate/
sudo chmod +x /usr/local/reportmate/managedreportsrunner
echo "ReportMate installed successfully!"
echo "Configure with: sudo /usr/local/reportmate/managedreportsrunner install --api-url YOUR_API_URL"
EOF
    chmod +x "$DMG_DIR/Install.sh"
    
    hdiutil create -volname "ReportMate ${VERSION}" \
                   -srcfolder "$DMG_DIR" \
                   -ov -format UDZO \
                   "${DIST_DIR}/${DMG_NAME}"
    
    log_success "DMG created: ${DIST_DIR}/${DMG_NAME}"
fi

# ═══════════════════════════════════════════════════════════════════════════
# GIT TAG
# ═══════════════════════════════════════════════════════════════════════════

if [ "$CREATE_TAG" = true ]; then
    log_step "Creating git tag..."
    
    TAG_NAME="v${VERSION}"
    
    if git tag -l | grep -q "^${TAG_NAME}$"; then
        log_warn "Tag ${TAG_NAME} already exists, skipping"
    else
        git tag -a "${TAG_NAME}" -m "Release ${VERSION}"
        git push origin "${TAG_NAME}"
        log_success "Tag created and pushed: ${TAG_NAME}"
    fi
fi

# ═══════════════════════════════════════════════════════════════════════════
# GITHUB RELEASE
# ═══════════════════════════════════════════════════════════════════════════

if [ "$CREATE_RELEASE" = true ]; then
    log_step "Creating GitHub release..."
    
    if ! command -v gh &> /dev/null; then
        log_error "GitHub CLI (gh) is not installed"
        exit 1
    fi
    
    RELEASE_NOTES="## ReportMate macOS Client v${VERSION}

### Changes
- Built on $(date -u)
- Swift version: ${SWIFT_VERSION}

### Installation
Download \`ReportMate-${VERSION}.pkg\` and run the installer.

### Checksums
\`\`\`
$(cd "${DIST_DIR}" && shasum -a 256 ReportMate-${VERSION}.*)
\`\`\`
"
    
    gh release create "v${VERSION}" \
        --title "ReportMate macOS ${VERSION}" \
        --notes "$RELEASE_NOTES" \
        "${DIST_DIR}/ReportMate-${VERSION}".*
    
    log_success "GitHub release created"
fi

# ═══════════════════════════════════════════════════════════════════════════
# INSTALL
# ═══════════════════════════════════════════════════════════════════════════

if [ "$INSTALL" = true ]; then
    log_step "Installing package..."
    
    PKG_PATH="${DIST_DIR}/ReportMate-${VERSION}.pkg"
    
    if [ -f "$PKG_PATH" ]; then
        sudo installer -pkg "$PKG_PATH" -target /
        log_success "Package installed"
    else
        log_warn "PKG not found, copying binary directly..."
        sudo mkdir -p /usr/local/reportmate
        sudo cp "${DIST_DIR}/${PRODUCT_NAME}" /usr/local/reportmate/
        sudo chmod +x /usr/local/reportmate/${PRODUCT_NAME}
        log_success "Binary installed to /usr/local/reportmate/"
    fi
fi

# ═══════════════════════════════════════════════════════════════════════════
# CLEANUP OLD VERSIONS
# ═══════════════════════════════════════════════════════════════════════════

log_step "Cleaning up old versions..."

# Remove old versioned artifacts (keep only current version)
find "${DIST_DIR}" -name "ReportMate-*.pkg" ! -name "ReportMate-${VERSION}.pkg" -delete
find "${DIST_DIR}" -name "ReportMate-*.zip" ! -name "ReportMate-${VERSION}.zip" -delete
find "${DIST_DIR}" -name "ReportMate-*.dmg" ! -name "ReportMate-${VERSION}.dmg" -delete

# Remove old binaries (keep only the current product name and standard file types)
find "${DIST_DIR}" -type f -perm +111 ! -name "${PRODUCT_NAME}" ! -name "*.pkg" ! -name "*.zip" ! -name "*.dmg" ! -name "*.txt" -delete

log_success "Old versions cleaned up"

# ═══════════════════════════════════════════════════════════════════════════
# SUMMARY
# ═══════════════════════════════════════════════════════════════════════════

echo ""
log_header "Build Complete!"
echo ""
log_info "Artifacts created in ${DIST_DIR}:"
ls -la "${DIST_DIR}"
echo ""
log_info "Test the binary with: ${DIST_DIR}/${PRODUCT_NAME} --help"
