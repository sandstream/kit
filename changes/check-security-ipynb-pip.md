### Added

- **Jupyter notebook `!pip` / `%pip` pin check (`kit security`).** Scans bounded `.ipynb` code cells for unpinned inline `!pip install`, `%pip install`, and `!python -m pip install` packages during `checkPinnedVersions` and reports them alongside `package.json` and `requirements.txt` pins.
