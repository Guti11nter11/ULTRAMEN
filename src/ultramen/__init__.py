"""ULTRAMEN: offline supply-chain security scanner for npm, PyPI and GitHub Actions."""

__version__ = "0.1.0"

from .engine import scan_path  # noqa: E402

__all__ = ["scan_path", "__version__"]
