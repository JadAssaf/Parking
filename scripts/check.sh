#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
plutil -lint Parking/Info.plist Parking.xcodeproj/project.pbxproj
for configuration in Debug Release; do
    xcodebuild -quiet -project Parking.xcodeproj -scheme Parking \
        -configuration "$configuration" -destination 'generic/platform=iOS' \
        -derivedDataPath "$work" CODE_SIGNING_ALLOWED=NO build
done
