# feeds — List the feed catalog and last sync status

Shows every built-in and custom feed with its status, item counts, duplicates
and last success. Without an abuse.ch key, URLhaus and ThreatFox report
`unconfigured` instead of an error.

## Synopsis

      warden feeds [--region global|cn] [--json]

## Examples

      warden feeds
      warden feeds --json
      warden feeds --region cn

## See also

      warden man sync
      warden man export
