### Fixed

- **`kit triage skill` no longer fails a skill on a blanked-out example key.** A reference page that wrote a Google API key as `AIza` and 35 `X`, or as `AIzaSyA1B2C3D4E5…`, failed the whole plugin CRITICAL. A key match with a run of eight `X`, `x` or `*`, or an ascending run (`A1B2C3D4`, `ABCDEFGH`, `12345678`), is now a placeholder warning that names the file. It is a placeholder only when every match of that kind in the file has such a run. A key without one still fails.
