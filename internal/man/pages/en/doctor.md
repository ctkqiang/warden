# doctor — Diagnose environment, database and feed connectivity

Read-only diagnostics with a pass/warn/fail result per check: runtime, config,
permissions, database, integrity, disk write, language, proxy, abuse.ch key
and feed reachability. Network probes use HEAD only and never download feeds.

## Synopsis

      warden doctor [--offline] [--json]

## Examples

      warden doctor
      warden doctor --offline
      warden doctor --json

## Exit code

      0   no failures (warnings allowed)
      1   at least one check failed
