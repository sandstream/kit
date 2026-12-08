### Security

- **`kit triage npm` and `kit triage pip` now ask OSV about the exact version they triage.** Before,
  `react-server-dom-webpack@19.0.0` (CVE-2025-55182, React2Shell) passed with no advisory line,
  though the gem, cargo and go triages already asked OSV. A known advisory is one WARNING that names
  each advisory id, its CVE alias and the first fixed version; a `MAL-` record is a CRITICAL. When
  OSV cannot be reached, the report prints `advisories` as a `NOT CHECKED` probe with the reason `unknown`,
  never "none". Under air-gap (`KIT_AIRGAP`) or with a registry mirror named
  (`KIT_NPM_REGISTRY`, `KIT_PYPI_INDEX`, ...), only a `KIT_OSV_API` mirror is asked; without one the
  probe is not checked and no package name goes to the public OSV host. The check lives in `skills/triage/scripts/npm_hooks.py`
  because `triage.py` is size-frozen. Found in kit-research `react2shell-llm-key-theft-vs-kit`.
