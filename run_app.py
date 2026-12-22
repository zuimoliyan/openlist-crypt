"""Entry point for running from source or freezing with PyInstaller.

    python run_app.py
"""

import multiprocessing
import sys

from openlist_crypt.server import main

if __name__ == "__main__":
    multiprocessing.freeze_support()
    sys.exit(main())
