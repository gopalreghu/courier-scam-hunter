"""Same as `python -m scamhunt collect`: download every free feed into data/raw/ (about 30 MB)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scamhunt.collect import collect  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
collect(ROOT / "data" / "raw", ROOT / "data" / "snapshots", daily_only="--daily-only" in sys.argv)
