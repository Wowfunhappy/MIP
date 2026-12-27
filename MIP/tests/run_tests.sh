#!/bin/sh
set -eu

DIR=$(cd "$(dirname "$0")" && pwd)
MIP_DIR=$(cd "$DIR/.." && pwd)
SYSROOT="${SYSROOT:-/}"
BUILD="$MIP_DIR/build/tests"
MIP_TMP="$BUILD/mip_root"

rm -rf "$BUILD"
mkdir -p "$MIP_TMP/Bundles/ReproBundle.bundle/Contents/MacOS"
mkdir -p "$MIP_TMP/Bundles/ReproSimblEarly.bundle/Contents/MacOS"
mkdir -p "$MIP_TMP/Bundles/ReproSimblLate.bundle/Contents/MacOS"
mkdir -p "$BUILD/ReproSimblHost.app/Contents/MacOS"

cp "$MIP_DIR/build/loader.dylib" "$MIP_TMP/loader.dylib"

cat > "$MIP_TMP/Bundles/ReproBundle.bundle/Contents/Info.plist" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleExecutable</key>
	<string>ReproBundle</string>
	<key>CFBundleIdentifier</key>
	<string>com.Wowfunhappy.MIP.ReproBundle</string>
	<key>CFBundlePackageType</key>
	<string>BNDL</string>
	<key>MIPExecutableNames</key>
	<array>
		<string>test_loader_reentrancy_x86_64</string>
		<string>test_loader_reentrancy_i386</string>
		<string>test_catch_up_idle</string>
		<string>test_i386</string>
	</array>
	<key>MIPSupportsGC</key>
	<true/>
</dict>
</plist>
EOF

cat > "$MIP_TMP/Bundles/ReproSimblEarly.bundle/Contents/Info.plist" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleExecutable</key>
	<string>ReproSimblEarly</string>
	<key>CFBundleIdentifier</key>
	<string>com.Wowfunhappy.MIP.ReproSimblEarly</string>
	<key>CFBundlePackageType</key>
	<string>BNDL</string>
	<key>NSPrincipalClass</key>
	<string>MIPReproSimblEarly</string>
	<key>MIPLoadEarly</key>
	<true/>
	<key>SIMBLTargetApplications</key>
	<array>
		<dict>
			<key>BundleIdentifier</key>
			<string>com.Wowfunhappy.MIP.ReproSimblHost</string>
		</dict>
	</array>
</dict>
</plist>
EOF

cat > "$MIP_TMP/Bundles/ReproSimblLate.bundle/Contents/Info.plist" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleExecutable</key>
	<string>ReproSimblLate</string>
	<key>CFBundleIdentifier</key>
	<string>com.Wowfunhappy.MIP.ReproSimblLate</string>
	<key>CFBundlePackageType</key>
	<string>BNDL</string>
	<key>NSPrincipalClass</key>
	<string>MIPReproSimblLate</string>
	<key>SIMBLTargetApplications</key>
	<array>
		<dict>
			<key>BundleIdentifier</key>
			<string>com.Wowfunhappy.MIP.ReproSimblHost</string>
		</dict>
	</array>
</dict>
</plist>
EOF

cat > "$BUILD/ReproSimblHost.app/Contents/Info.plist" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleExecutable</key>
	<string>ReproSimblHost</string>
	<key>CFBundleIdentifier</key>
	<string>com.Wowfunhappy.MIP.ReproSimblHost</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
</dict>
</plist>
EOF

# Build universal (x86_64 + i386) MIP and SIMBL test bundles
cc -g -mmacosx-version-min=10.9 -isysroot "$SYSROOT" -arch x86_64 -arch i386 -bundle \
    -framework Foundation "$DIR/repro_bundle.m" \
    -o "$MIP_TMP/Bundles/ReproBundle.bundle/Contents/MacOS/ReproBundle"

cc -g -mmacosx-version-min=10.9 -isysroot "$SYSROOT" -arch x86_64 -arch i386 -bundle \
    -DSIMBL_CLASS=MIPReproSimblEarly '-DSIMBL_KIND="early"' \
    -framework Foundation "$DIR/repro_simbl.m" \
    -o "$MIP_TMP/Bundles/ReproSimblEarly.bundle/Contents/MacOS/ReproSimblEarly"

cc -g -mmacosx-version-min=10.9 -isysroot "$SYSROOT" -arch x86_64 -arch i386 -bundle \
    -DSIMBL_CLASS=MIPReproSimblLate '-DSIMBL_KIND="late"' \
    -framework Foundation "$DIR/repro_simbl.m" \
    -o "$MIP_TMP/Bundles/ReproSimblLate.bundle/Contents/MacOS/ReproSimblLate"

# Build loader reentrancy test for both x86_64 and i386
cc -g -mmacosx-version-min=10.9 -isysroot "$SYSROOT" -arch x86_64 \
    -framework Foundation -framework CoreFoundation \
    "$DIR/test_loader_reentrancy.m" \
    -o "$BUILD/test_loader_reentrancy_x86_64"

cc -g -mmacosx-version-min=10.9 -isysroot "$SYSROOT" -arch i386 \
    -framework Foundation -framework CoreFoundation \
    "$DIR/test_loader_reentrancy.m" \
    -o "$BUILD/test_loader_reentrancy_i386"

# Build SIMBL compatibility host app
cc -g -mmacosx-version-min=10.9 -isysroot "$SYSROOT" -arch x86_64 \
    -framework Foundation -framework CoreFoundation \
    "$DIR/test_simbl_compat.m" \
    -o "$BUILD/ReproSimblHost.app/Contents/MacOS/ReproSimblHost"

# Build x86_64 catch-up idle + end-to-end Mach hijack test against real injector.o
cc -g -mmacosx-version-min=10.9 -isysroot "$SYSROOT" -I"$MIP_DIR" -arch x86_64 \
    -framework Foundation -framework CoreFoundation \
    "$DIR/test_catch_up_idle.m" "$MIP_DIR/build/injector/injector.o" \
    -o "$BUILD/test_catch_up_idle"

# Build x86_64 injector error-handling + LC_UUID + find_check_in_thread test
cc -g -mmacosx-version-min=10.9 -isysroot "$SYSROOT" -I"$MIP_DIR" -arch x86_64 \
    -framework CoreFoundation -framework CoreServices \
    "$DIR/test_inject_errors.c" "$MIP_DIR/build/injector/injector.o" \
    -o "$BUILD/test_inject_errors"

# Build i386 test covering injected_i386 %ebp preservation and i386 idle invariants
cc -g -mmacosx-version-min=10.9 -isysroot "$SYSROOT" -I"$MIP_DIR" -arch i386 \
    -framework Foundation -framework CoreFoundation \
    "$DIR/test_i386.m" \
    -o "$BUILD/test_i386"

FAILURES=0
run_case() {
    if ! "$@"; then
        FAILURES=$((FAILURES + 1))
    fi
}

echo "=== test_loader_reentrancy (x86_64) ==="
run_case "$BUILD/test_loader_reentrancy_x86_64" "$MIP_TMP/loader.dylib" locked-main
run_case "$BUILD/test_loader_reentrancy_x86_64" "$MIP_TMP/loader.dylib" idle-main
run_case "$BUILD/test_loader_reentrancy_x86_64" "$MIP_TMP/loader.dylib" before-nsapp
run_case "$BUILD/test_loader_reentrancy_x86_64" "$MIP_TMP/loader.dylib" bg-thread

echo "=== test_loader_reentrancy (i386) ==="
run_case "$BUILD/test_loader_reentrancy_i386" "$MIP_TMP/loader.dylib" locked-main
run_case "$BUILD/test_loader_reentrancy_i386" "$MIP_TMP/loader.dylib" idle-main
run_case "$BUILD/test_loader_reentrancy_i386" "$MIP_TMP/loader.dylib" before-nsapp
run_case "$BUILD/test_loader_reentrancy_i386" "$MIP_TMP/loader.dylib" bg-thread

echo "=== test_simbl_compat (x86_64) ==="
run_case "$BUILD/ReproSimblHost.app/Contents/MacOS/ReproSimblHost" "$MIP_TMP/loader.dylib" running-deferred
run_case "$BUILD/ReproSimblHost.app/Contents/MacOS/ReproSimblHost" "$MIP_TMP/loader.dylib" early-launch

echo "=== test_catch_up_idle (x86_64) ==="
run_case "$BUILD/test_catch_up_idle" "$MIP_TMP/loader.dylib" reject-rpc
run_case "$BUILD/test_catch_up_idle" "$MIP_TMP/loader.dylib" accept-idle
run_case "$BUILD/test_catch_up_idle" "$MIP_TMP/loader.dylib" reject-busy
run_case "$BUILD/test_catch_up_idle" "$MIP_TMP/loader.dylib" end-to-end

echo "=== test_inject_errors (x86_64) ==="
run_case "$BUILD/test_inject_errors"

echo "=== test_inject_cli ==="
if "$MIP_DIR/build/inject" -i launchservicesd /usr/share/mip/loader.dylib -w4 >/dev/null 2>&1; then
    echo "FAIL [inject-cli-reject-idle-with-wait]: accepted -i with -w"
    FAILURES=$((FAILURES + 1))
else
    echo "PASS [inject-cli-reject-idle-with-wait]"
fi

echo "=== test_i386 (i386 payload backtrace + idle predicate) ==="
run_case "$BUILD/test_i386" checkin-sync "$MIP_DIR/build/injector/payloads/injected_i386.c.bin" "$MIP_TMP/loader.dylib"
run_case "$BUILD/test_i386" reject-rpc
run_case "$BUILD/test_i386" accept-idle

if [ "$FAILURES" -ne 0 ]; then
    echo "=== $FAILURES test(s) FAILED ==="
    exit 1
fi
echo "=== All tests PASSED ==="
