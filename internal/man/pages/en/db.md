# db — Database maintenance

Inspect, verify and compact the embedded SQLite database. Destructive
operations require an interactive confirmation or `--yes`.

## Synopsis

      warden db info|integrity|vacuum|optimize|prune|backup|reset

## Subcommands

      info       path, size, row counts, schema version, last sync
      integrity  PRAGMA integrity_check
      vacuum     rebuild the file and report reclaimed bytes
      optimize   update query planner stats and truncate WAL
      prune      delete indicators older than --days (default 180)
      backup     VACUUM INTO a consistent snapshot file
      reset      delete all indicators, feed states and sync history

## Examples

      warden db info
      warden db prune --days 90 --yes
      warden db backup /tmp/warden-backup.db
