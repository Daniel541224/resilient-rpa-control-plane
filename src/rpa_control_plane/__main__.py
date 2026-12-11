"""Module entrypoint for `python -m rpa_control_plane`."""

from __future__ import annotations

import sys

from rpa_control_plane.cli import main

if __name__ == "__main__":
    sys.exit(main())
