# Web dashboard and query log

With a `[web]` section, Resolute keeps one query record per answered query in a SQLite query log and serves two pages from it: the dashboard (`/`) and the query log (`/log`). Launch with `WEB=1` to turn it on. The run gets its own web port, from 18053 up, and keeps its own database at `<run>/query-log.sqlite`.

## Sub-features

- `recording` writes one row per answered query: cache hits (`cached = 1`, with the route the cached answer was fetched by), rule and default routes, and Resolute's own SERVFAIL when an upstream cannot be reached (`rcode = 'ServFail'`, `error` set). It records the client IP of UDP, TCP, IPv4, and IPv6 queries. Packets that do not parse (FORMERR) are not recorded.
- `dashboard` shows totals, cache hit rate, failure rate, average upstream time, queries per hour, and top 10 lists of domains, clients, failed domains, upstreams, and rule hits, over the last 24 hours (`/?range=24h`) or 7 days (`/?range=7d`). Each domain or client in a list links to the query log with an exact `name=` or `client=` filter, so the log shows exactly the records the list counts.
- `memory` shows, at page load, the process's resident memory, the DNS cache's estimated size and entry count, the GeoIP database's size, and the rest of the resident memory (Other).
- `query-log` lists records newest first, 100 per page, with "Load more" (`/log/rows?...&before=<id>`). It can search by domain or client fragment (`q`), filter by an exact `name` or `client`, and filter by `status=all|cached|failed`.
- `basic-auth`: when `WEB_USER`/`WEB_PASS` are set, every path, including the assets, answers 401 with `WWW-Authenticate: Basic` unless the request has the right credentials.
- `startup-checks`: a busy web port, a database that cannot be opened, `retention_days` outside 1 to 90, or only one of `username`/`password` stops startup with an error.

## How to get to it (user POV)

- Add `[web]` to the config, start Resolute, and open `http://127.0.0.1:8053/` in a browser.

## Driving it with verify.sh

Preconditions:

- Launch with `WEB=1 $V launch`. Add `BROKEN=1` for failure journeys, and `WEB_USER=admin WEB_PASS=s3cret` for auth journeys. `READY` then also prints `web=http://127.0.0.1:<port>`.

- **Recording.** Send `$V q r1 example.com A`, then the same query again (a cache hit), `$V q r2 www.baidu.cn A`, `$V q r3 github.com AAAA` (default route), `$V q r4 example.org A +tcp`, and `dig @::1 -p <port> www.example.net A`. Wait about a second for the batched write, then run `$V sql "SELECT client, name, query_type, cached, rule_index, matched, upstream, rcode, error, duration_ms FROM queries ORDER BY id"`. Expect one row per query: the cache hit has `cached = 1` and the same route columns as the first `example.com` row, the default route has an empty `rule_index`, and the `::1` query has client `::1`. The two readiness probes are recorded too.
- **Failure.** With `BROKEN=1`, `$V q broken broken.test A` gets `status: SERVFAIL`. Its row has the `broken.test` rule's `rule_index` (5 without `DOT=1`), `upstream = broken`, `rcode = ServFail`, and the connection error in `error`.
- **Dashboard.** `$V web /` returns 200. Check the four cards against `$V sql` totals: the cache hit rate is `sum(cached) / count(*)`, and the average upstream time is `avg(duration_ms)` over `cached = 0`. Check that ranking links have the form `href="/log?q=&#38;status=all&#38;name=<domain>"` (or `client=<ip>`), and that `$V web '/log?name=example.org'` leaves out `data.example.org`. `$V web '/?range=7d'` returns 200. The Memory cards show MB values, and the DNS cache card's entry count grows by one for each new name you query.
- **Query log.** `$V web '/log?q=broken&status=failed'` shows only `broken.test`, with the error under the response. To see paging, send more than 100 unique queries, for example `for i in $(seq 1 120); do dig @127.0.0.1 -p <port> +short page$i.invalid >/dev/null; done`. `/log` then ends with a "Load more" button whose `hx-get` is `/log/rows?q=&#38;status=all&#38;before=<id>`.
- **Basic Auth.** `$V web /` and `$V web /log -u admin:wrong` answer `401` with `www-authenticate: Basic realm="Resolute"`. `$V web / -u admin:s3cret` answers 200.
- **In a browser.** The htmx parts (search as you type, the status select, Load more, and local times) run only in a browser. Drive real Chrome with Playwright from a scratch directory, for example `uv run --no-project --with playwright python -I check.py <web url>`, where the script calls `p.chromium.launch(channel="chrome")` and sets `timezone_id="Asia/Shanghai"`. Check that `<time>` text is no longer UTC, that typing in the search box narrows `#rows` without a page load, that "Load more" appends rows, and that the console shows no errors.
- **Startup checks.** Copy the run's `config.toml`, change the DNS port, and start `target/debug/resolute -c <copy>` while the run still holds the web port. It must exit 1 with `Failed to listen for the web dashboard`. Do the same with `username` but no `password`.

## Gotchas

- Records are written in batches by a background thread, so `$V sql` right after a `q` can miss the last query. Wait about a second.
- Rows are ordered by when their write was queued (row id), so concurrent queries can appear slightly out of order by their `Time` column.
- Askama escapes `&` as `&#38;` and `<` as `&#60;`, not `&amp;` and `&lt;`. Search the HTML for those forms.
- The database persists in the run dir after `stop`. A new launch gets a new run dir and an empty log.
- `assets/app.css` is generated. If a page looks unstyled after a template change, run `scripts/build-css.sh` and rebuild before launching.
