# patterns — Show root-domain, /24 subnet and URI-path clusters

Attackers rotate subdomains, IPs and hosts; these clusters survive the
rotation. Scores are 0-100; levels are low/medium/high by cluster size.

## Synopsis

      warden patterns [--kind root_domain|ip_prefix_24|url_path] [--limit 25] [--json]

## Examples

      warden patterns
      warden patterns --kind root_domain --limit 50
      warden patterns --json

## See also

      warden man lookup
