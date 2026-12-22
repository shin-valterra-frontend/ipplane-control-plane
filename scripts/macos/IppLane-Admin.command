#!/bin/bash
# Launch IppLane with the administrator rights pf needs. Double-click this file (Terminal asks for
# your password). Data lives in ~/Library/Application Support/IppLane.
APP="/Applications/IppLane.app"
[ -d "$APP" ] || APP="$(cd "$(dirname "$0")" && pwd)/IppLane.app"
DATA="$HOME/Library/Application Support/IppLane"
mkdir -p "$DATA"
exec sudo env IPPLANE_ROOT="$DATA" "$APP/Contents/MacOS/ipplane-app"
