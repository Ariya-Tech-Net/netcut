"""Entry point for the bundled netcut executable.

Double-clicking the built .exe launches the web dashboard in the system tray
(and opens the browser). Any CLI arguments are passed straight through, so the
same .exe also works as `netcut.exe scan`, `netcut.exe web --iface ...`, etc.
"""

import sys

from netcut.cli import main

if __name__ == "__main__":
    if len(sys.argv) == 1:
        sys.argv += ["web", "--tray"]
    main()
