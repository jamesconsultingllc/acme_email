#!/bin/bash
# Double-click in Finder to start ACME Email S/MIME; see launch-gui.sh.
# Run "./launch-gui.command --choose-folder" to pick the certificate folder again,
# or "./launch-gui.command --uninstall" to remove it (your certificates are kept).
exec /bin/bash "$(dirname "$0")/launch-gui.sh" "$@"
