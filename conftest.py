"""Root conftest.py — ensures the app package is importable during tests."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
