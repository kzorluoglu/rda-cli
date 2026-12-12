# Agent interface

- Commands never prompt interactively.
- `inspect` prints one JSON object to stdout.
- `list` prints one JSON object per matching file (JSON Lines) to stdout and a summary to stderr.
- `extract` prints one JSON result object to stdout; diagnostics go to stderr.
- Failures are JSON on stderr with `ok: false`, an error `code`, and a human-readable `message`.
- Exit codes: `0` success, `2` argument errors, `3` unsupported/corrupt archive, `4` I/O or extraction errors.
- Treat archive paths as untrusted. Keep all extracted paths beneath the requested output directory.
- Never modify source archives.
