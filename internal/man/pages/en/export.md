# export — Export indicators as JSON, CSV or STIX 2.1

Writes to stdout by default, or to a file with `--out`. STIX output uses
deterministic indicator ids so repeated exports can be de-duplicated by
downstream tooling.

## Synopsis

      warden export [--format json|csv|stix2] [--type url|domain|ip|hash|cve] [--since 24h] [--limit 5000] [--out file|-]

## Examples

      warden export --format stix2 --out iocs.stix.json
      warden export --format csv --type domain > domains.csv
      warden export --since 7d --format json

## See also

      warden man feeds
