# sync — Fetch all enabled IOC feeds into SQLite

Runs one synchronization now: concurrent fetch + parse, single-writer upsert,
per-feed status and a sync run record. Requires no key for the default feeds;
URLhaus/ThreatFox need a free abuse.ch Auth-Key.

## Synopsis

      warden sync [--feed name[,name]] [--region global|cn] [--timeout 45s] [--concurrency 4] [--dry-run] [--json]

## Options

      --feed <names>       only sync these feeds
      --region global|cn   cn puts China-friendly mirrors first
      --timeout <dur>      per-feed request timeout
      --concurrency <n>    parallel fetches (1..32)
      --dry-run            fetch and parse, write nothing
      --json               machine-readable report

## Examples

      warden sync
      warden sync --region cn
      warden sync --feed openphish,feodo --dry-run

## See also

      warden man feeds
      warden man configuration
