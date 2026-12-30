"""Allow running blood-browser-extract as `python3 -m blood_browser_extract`."""

import sys

from blood_browser_extract.cli import main

if __name__ == "__main__":
    sys.exit(main())
