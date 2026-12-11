#!/bin/sh
# Starts the SOAR Control Panel on Linux or macOS. Needs Python 3.9 or newer; the first start gets the window toolkit (Qt) by itself.
# Debian/Ubuntu, once before the first start: sudo apt install python3-venv libxcb-cursor0   (the app's own Python environment, and Qt's windows;
# python3-tk as well shows the first start in a small window instead of the terminal)
cd "$(dirname "$0")" || exit 1
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
    echo 'The SOAR Control Panel needs Python 3.9 or newer, and this computer does not have it.'
    echo '  macOS:          https://www.python.org/downloads/  (or: brew install python-tk)'
    echo '  Debian/Ubuntu:  sudo apt install python3 python3-venv python3-tk libxcb-cursor0'
    echo '  Fedora:         sudo dnf install python3 python3-tkinter xcb-util-cursor'
    echo 'Then start this file again.'
    exit 1
fi
exec python3 soar_control_panel.py "$@"
