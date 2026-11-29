### Fixed

- Verify declared Go module versions against the observed `go.mod` and applicable `go.sum` before accepting a complete OSV report. Retain findings when a report omits versions or leaves a replacement unresolved.
