### Fixed

- **`kit security scan-artifact` no longer claims a credential-shape scan it never ran.** A clean
  result printed "no matches for 31 known credential shapes", a line copied from `scan-build`.
  `scan-artifact` runs only ClamAV, so the headline is now built from the engine that produced the
  verdict: `ClamAV (clamscan): no known-malware signature matched`. Found by a kit-research note
  measuring kit against a disk-image side-load campaign.
