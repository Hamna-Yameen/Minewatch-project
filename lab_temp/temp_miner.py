"""Committed lab_temp test script for MineWatch (triggers temp-folder rule +20)."""

from __future__ import annotations

import multiprocessing
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from simulator.miner_sim import main

if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()
