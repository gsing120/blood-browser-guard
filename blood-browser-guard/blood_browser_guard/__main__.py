"""Allow running blood-browser-guard as `python3 -m blood_browser_guard`."""

import sys

from blood_browser_guard.cli import main

if __name__ == "__main__":
    sys.exit(main())
