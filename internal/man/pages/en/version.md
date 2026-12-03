# version — Version, build metadata and paths

Prints the version, how the binary was built (release pipeline, `go install`,
or a local build), the VCS commit and commit time, the platform, the Go
toolchain, the data directory and the upgrade command.

## Synopsis

      warden version [--json]

## Options

      --json     Stable JSON fields for scripts

## Notes

`--version` / `-V` print the version without the banner and without the
developer block, which is what packaging scripts usually want.
