# warden — Local-first blue-team IOC workbench

Warden is a single Go binary that keeps a local threat-intelligence corpus for
blue-team triage. It downloads public IOC feeds as inert text, stores them in an
embedded SQLite database (WAL mode), and answers three questions offline:

1. Have we seen this exact indicator before?
2. Is it related to known infrastructure (same root domain, /24 subnet, URI path)?
3. Which feeds corroborate it, and when was it last observed?

Warden never resolves, visits or scans the indicators it stores. Enrichment is a
separate, explicit action that discloses the indicator to a third-party API.

## Synopsis

      warden [global options] <command> [command options]

## Commands

      serve      Start the web dashboard and REST API
      sync       Fetch all enabled IOC feeds into SQLite
      lookup     Triage an indicator, file or raw log block
      stats      Show corpus KPIs and feed health
      patterns   Show root-domain, /24 subnet and URI-path clusters
      feeds      List the feed catalog and sync status
      enrich     Passive enrichment (public and optional commercial APIs)
      export     Export indicators as JSON, CSV or STIX 2.1
      db         Database maintenance
      config     Show, initialize or edit the configuration
      doctor     Diagnose environment, database and connectivity
      update     Check for a newer release
      man        Read this manual
      version    Version, build metadata and paths
      help       Grouped help overview

## Files

      ~/.config/warden/config.yaml   configuration (0600)
      ~/.config/warden/warden.db     SQLite corpus (WAL sidecars alongside)
      ~/.config/warden/backups/      database backups

On macOS the root is `~/Library/Application Support/warden`; on Windows it is
`%AppData%\warden`. Override it with `WARDEN_HOME`.

## First run

      warden sync
      warden serve
      # open http://127.0.0.1:8080

## Exit codes

      0    success
      1    runtime error
      2    usage error
      3    lookup found no match
      130  interrupted

## See also

      warden man serve
      warden man sync
      warden man lookup
      warden man configuration
