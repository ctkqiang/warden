# stats — Show corpus KPIs and feed health

Prints database size, IOC totals, type distribution, top malware families,
feed contribution and the last sync summary. `--json` returns the same data
as the dashboard uses.

## Synopsis

      warden stats [--json]

## Examples

      warden stats
      warden stats --json | jq '.totals'
