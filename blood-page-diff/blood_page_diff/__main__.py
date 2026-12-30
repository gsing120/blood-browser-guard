"""Allow running blood-page-diff as `python3 -m blood_page_diff`."""

import sys

from blood_page_diff.cli import main

if __name__ == "__main__":
    sys.exit(main())
