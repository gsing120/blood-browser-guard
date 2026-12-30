"""Allow running blood-browser-benchmark as `python3 -m blood_browser_benchmark`."""

import sys

from blood_browser_benchmark.cli import main

if __name__ == "__main__":
    sys.exit(main())
