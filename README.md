# rda-cli

An agent-friendly command line tool for inspecting and extracting Anno RDA archives. This is a separate implementation; it does not modify or require RDAExplorer.

## Commands

```text
rda-cli inspect <archive.rda>
rda-cli list <archive.rda> [--pattern <glob>]
rda-cli extract <archive.rda> --out <directory> [--pattern <glob>]
```

`inspect` prints JSON, `list` prints JSON Lines, and `extract` prints a JSON summary. Errors are JSON on stderr. Exit codes: `0` success, `2` invalid arguments, `3` unsupported/corrupt archive, `4` I/O or extraction error.

The initial release reads RDA v2.0 and v2.2, including compressed and encrypted blocks. Memory-resident blocks and archive rewriting are not implemented yet. Archive files are opened read-only.

## Build

Requires Go 1.22 or newer:

```sh
go build -o rda-cli .
```

The GitHub Actions workflow attaches single-file builds for Windows, Linux, and macOS to GitHub Releases created from `v*` tags.
