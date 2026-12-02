# Rule routing

Resolute picks the upstream for each query by checking the configured `[[rules]]` in order. The first rule that matches wins. A query that matches no rule goes to `[default]`. The log line for each query names the rule number, how the rule matched, and the upstream it chose.

## Sub-features

- `route-domain` matches an exact `domain` entry.
- `route-suffix` matches a `domain_suffix` entry, including subdomains.
- `route-keyword` matches a `domain_keyword` substring.
- `route-list-file` matches `domain:` (suffix) and `full:` (exact) lines in a local v2fly-format `domain_list_file`.
- `route-default` sends a query that matches no rule to the `[default]` upstream.
- `route-geoip-check` asks `cloudflare` again when a default-route answer has A/AAAA addresses and none is in CN (only with `GEOCHECK=1`).
- `route-geosite` matches `domain_list` names from v2fly geosite (not in the base config; see Gotchas).

## How to get to it (user POV)

- Write `[[rules]]` and `[default]` in the config file, start `resolute -c <config>`, and send queries.

## Driving it with verify.sh

Preconditions:

- A fresh `$V launch`. None of the names below has been queried yet in this run.

- **Exact domain.** Run `$V q rule-domain example.com A`. The log shows `example.com A [rule#1 domain:example.com] -> cloudflare via direct [ECS:none]`.
- **Suffix.** Run `$V q rule-suffix www.gov.cn A`. The log shows `[rule#2 domain_suffix:cn] -> alidns via direct`, and the answers are tagged `(CN)`.
- **Keyword.** Run `$V q rule-keyword o-o.myaddr.l.google.com TXT`. The log shows `[rule#3 domain_keyword:myaddr] -> google`.
- **List file, full.** Run `$V q rule-list-full www.example.net A`. The log shows `[rule#4 domain:www.example.net] -> cloudflare`.
- **List file, suffix.** Run `$V q rule-list-suffix www.example.org A`. The log shows `[rule#4 domain_suffix:example.org] -> cloudflare`.
- **Default.** Run `$V q rule-default github.com A`. The log shows `github.com A [default] -> alidns via direct`.
- **GeoIP check.** Run `$V stop`, then `GEOCHECK=1 $V launch`, then `$V q geo github.com A`. The log has two lines: `github.com A [default] -> alidns ... => <ip>(SG or another non-CN country)`, then `github.com A [default geoip:!CN] -> cloudflare via direct [ECS:none] => ...`. dig shows the second answer. `$V q geo-cn baidu.com A` logs only `[default] -> alidns ... (CN)`. With `WEB=1` also set, `$V web "/log?q=github.com"` shows `default geoip:!CN` and `cloudflare via direct`.
- **First match wins.** `example.com` is rule #1 only. `sub.example.com` matches no rule, so `$V q rule-nomatch sub.example.com A` logs `[default] -> alidns ... => NXDomain`.

## Gotchas

- A name that was already queried in this run logs `[CACHE]` with no rule. Use a new name, or launch again.
- `domain_list` (geosite names such as `cn`) downloads `dlc.dat.xz` from GitHub at startup into `~/Library/Caches/resolute/domain-lists`, the user's shared cache. The base config leaves it out on purpose. To verify it, add a `domain_list` rule to a copied config and expect network access to GitHub. A failed download only logs `Failed to load domain list`, and the rule then matches nothing.
- `regexp:` lines in domain lists are matched against the lowercased name. An invalid pattern logs `Skipping invalid domain regexp` at startup and is ignored.
- Within one rule the rule's own entries and its lists are merged, and the check order is: exact (`domain`, `full:`), then suffix (`domain_suffix`, `domain:`, longest suffix first), then keyword, then `regexp:`. Matching ignores case and a trailing dot. A suffix matches only on a label boundary, so `xbaidu.com` does not match `baidu.com`.
