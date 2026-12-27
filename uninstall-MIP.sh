#!/bin/sh
# Uninstalls MIP (Wowfunhappy's MIP package), including its bundles and settings.

[ "$(id -u)" = 0 ] || exec sudo "$0" "$@"
USER_HOME=$(eval echo "~$SUDO_USER")

# Stop the injector. launchservicesd keeps what it already loaded until it restarts.
launchctl unload /Library/LaunchDaemons/local.lsdinjector.plist

rm -f  /Library/LaunchDaemons/local.lsdinjector.plist
rm -rf /usr/share/mip
rm -f  /usr/local/bin/inject
rm -rf /usr/local/include/mip
rm -rf "$USER_HOME/Library/Application Support/MIP"

pkgutil --forget com.Wowfunhappy.MavMIP

echo "Uninstalled. Log out (or restart) to remove MIP from running apps."
