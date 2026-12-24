#!/bin/bash
# Runs the Munki section of the postinstall against a temporary folder.
# Usage: Tests/InstallerTests/munki-postflight.sh [build.sh]
BUILD="${1:-$(dirname "$0")/../../build.sh}"
ROOT=$(mktemp -d)
trap 'rm -rf "$ROOT"' EXIT
failures=0

awk '/^# MUNKI POSTFLIGHT INTEGRATION/{on=1} on; /skipping postflight integration/{print "fi"; exit}' "$BUILD" |
    sed "s#/usr/local/munki#$ROOT/munki#g; s#/Library/Managed Reports#$ROOT/reports#g; s#/Applications/Utilities#$ROOT/apps#g" > "$ROOT/section.sh"
grep -q REPORTMATE_EOF "$ROOT/section.sh" || { echo "Munki section not found in $BUILD"; exit 1; }

D="$ROOT/munki/postflight.d"
reset() { rm -rf "$ROOT/munki"; mkdir -p "$D"; }
install_client() { bash -c 'log_message() { :; }; chown() { :; }; . "$1"' _ "$ROOT/section.sh"; }
runner() { printf '#!/bin/bash\n# based on /usr/local/sal/\nfor s in "%s"/*; do "$s" "$1"; done # postflight.d\n' "$D" > "$1"; chmod 755 "$1"; }
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; failures=$((failures + 1)); fi; }
wrapper='grep -q "ReportMate postflight wrapper" "$ROOT/munki/postflight"'

reset; install_client
check "an empty slot gets the wrapper and the script" "$wrapper && [ -x '$D/reportmate.sh' ]"

reset; printf '#!/bin/bash\n# munkireport\n' > "$ROOT/munki/postflight"; install_client
check "a plain postflight moves into postflight.d" "$wrapper && [ -x '$D/munkireport.sh' ]"
install_client
check "installing again changes nothing" "$wrapper && [ \$(ls '$D' | wc -l) -eq 2 ]"

reset; runner "$ROOT/munki/postflight"; install_client
check "a runner stays in place" "! $wrapper && [ ! -e '$D/sal.sh' ] && [ -x '$D/reportmate.sh' ]"
# Only safe to run when no runner is left in postflight.d, or it would never end.
if [ "$(ls "$D")" = reportmate.sh ]; then
    printf '#!/bin/bash\necho run >> "%s/count"\n' "$ROOT" > "$D/reportmate.sh"
    "$ROOT/munki/postflight" auto
    check "one Munki run runs each script once" "[ \$(wc -l < '$ROOT/count') -eq 1 ]"
fi

reset; runner "$D/sal.sh"; printf '# Deployed by: ReportMate macOS Client\n# ReportMate postflight wrapper\n' > "$ROOT/munki/postflight"; install_client
check "a runner moved by an earlier version goes back" "! $wrapper && [ ! -e '$D/sal.sh' ] && grep -q postflight.d '$ROOT/munki/postflight'"

reset; runner "$D/sal.sh"; runner "$ROOT/munki/postflight"; install_client
check "a second runner is set aside" "[ ! -e '$D/sal.sh' ] && [ -f '$ROOT/munki/postflight-sal.sh.disabled' ]"

exit $((failures > 0))
