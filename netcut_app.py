"""Entry point for the bundled netcut executable.

Double-clicking the built .exe launches the dashboard in a standalone desktop
window (embedded WebView2 — no external browser) plus a system-tray icon. Any
CLI arguments are passed straight through, so the same .exe also works as
`netcut.exe scan`, `netcut.exe web --iface ...`, etc.
"""

import sys

from netcut.cli import main

if __name__ == "__main__":
    if len(sys.argv) == 1:
        sys.argv += ["web", "--window"]
    main()
