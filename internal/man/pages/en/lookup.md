# lookup — Triage an indicator, file or raw log block

Normalizes defanged input (hxxp://, evil[.]com), checks exact matches, then
scores pattern evidence: same root domain, same /24 subnet, reused URI path.
Exit code 3 means "not found" (script friendly).

## Synopsis

      warden lookup <indicator...> [--stdin] [--file path] [--enrich] [--limit 100] [--json]

## Options

      --stdin            read indicators or log lines from stdin
      --file <path>      read indicators or log lines from a file
      --enrich           passively enrich indicators with no match
      --limit <n>        maximum indicators to analyse
      --json             stable JSON output

## Examples

      warden lookup hxxp://evil[.]com/gate.php
      cat access.log | warden lookup --stdin
      warden lookup 47.98.12.34 --enrich

## See also

      warden man patterns
      warden man enrich
