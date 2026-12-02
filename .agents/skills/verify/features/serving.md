# Serving DNS

Resolute accepts standard DNS queries on every configured listen address, over both UDP and TCP, and answers them with the upstream's response. TCP connections may carry several queries.

## Sub-features

- `serve-udp4` answers UDP queries on the IPv4 listener.
- `serve-tcp4` answers TCP queries (2-byte length prefix) on the IPv4 listener.
- `serve-udp6` answers UDP queries on the IPv6 listener.
- `serve-ready` makes startup reach a state where queries resolve.

## How to get to it (user POV)

- Point any DNS client at the `listen` address, for example `dig @127.0.0.1 -p <port> name`.
- Add `+tcp` to use TCP.
- Use an IPv6 listen address such as `[::1]:<port>`.

## Driving it with verify.sh

Preconditions:

- `$V doctor` is all `ok`.

- **UDP IPv4.** Run `$V q udp4 example.com A`. dig shows `status: NOERROR` and `SERVER: 127.0.0.1#<port>`. The log shows `example.com A [rule#1 domain:example.com] -> cloudflare`.
- **TCP IPv4.** Run `$V q tcp4 www.example.org AAAA +tcp`. dig shows `status: NOERROR` with AAAA answers. The log shows `www.example.org AAAA [rule#4 domain_suffix:example.org]`.
- **UDP IPv6.** Run `dig @::1 -p <port> www.example.net A`, where the port comes from `target/verify/current/port`. You get A answers. Run `$V log | tail -1` to see the routing line.
- **Readiness.** Read the start of `evidence/server.log`. It has `UDP DNS server listening on 127.0.0.1:<port>`, the same line for TCP, and the same pair for `[::1]:<port>`.

## Gotchas

- `q` always targets `127.0.0.1`. Use raw dig for `::1`, and capture the log with `$V log`.
- A query the server cannot resolve (upstream error) gets `status: SERVFAIL` with its question echoed, over both UDP and TCP. The server logs `Failed to resolve query`. A packet that does not parse but has a readable 12-byte header gets `FORMERR`. A packet shorter than a header gets no reply.
- Startup blocks on loading GeoIP, and on downloading domain lists when a rule uses `domain_list`. The listener lines appear only after that.
