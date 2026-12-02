# EDNS Client Subnet

Resolute can attach an EDNS Client Subnet (ECS) option to the queries it forwards, so CDNs answer for the chosen network. The modes are `none`, `local` (`[default] local_ip`), `proxy` (the proxy's `outbound_ip`), and a literal IP or CIDR. A rule can override the upstream's mode.

## Sub-features

- `ecs-custom` forwards a literal subnet configured on the upstream.
- `ecs-none` sends no ECS when the mode is `none` (the default).
- `ecs-proxy` / `ecs-local` take the subnet from the proxy's `outbound_ip` / from `local_ip` (not in the base config).

## How to get to it (user POV)

- Set `edns_client_ip` on an `[upstreams.*]` entry, on a `[[rules]]` entry, or under `[default]`. Then query a name that routes there.

## Driving it with verify.sh

Preconditions:

- `$V doctor` is all `ok`. Outbound HTTPS to `8.8.8.8` works.

- **Custom subnet reaches the upstream.** Run `$V q ecs o-o.myaddr.l.google.com TXT`. Google answers this name with what it received. The answer section has `"edns0-client-subnet 120.76.0.0/14"`, and the log shows `[rule#3 domain_keyword:myaddr] -> google via direct [ECS:120.76.0.0/14]`. Both halves are needed: the log shows what Resolute meant to send, and the TXT record shows what Google actually received.
- **No ECS by default.** Rule #1 has no ECS. Run `$V q ecs-none example.com A`. The log shows `[ECS:none]`.

## Gotchas

- Only Google's servers answer `o-o.myaddr.l.google.com` with an ECS echo. Through Cloudflare or AliDNS the name routes but proves nothing about ECS.
- `local` mode with no `[default] local_ip` sends no ECS, even though the config comment says the IP is auto-detected. The log shows `[ECS:none]`.
- `dns.google` did not resolve from this machine. The base config uses `https://8.8.8.8/dns-query` instead.
