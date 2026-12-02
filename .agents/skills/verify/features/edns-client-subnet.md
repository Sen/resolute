# EDNS Client Subnet

Resolute can attach an EDNS Client Subnet (ECS) option to the queries it forwards, so CDNs answer for the chosen network. The modes are `none`, `local` (`[default] local_ip`), `proxy` (the proxy's `outbound_ip`), and a literal IP or CIDR. A rule can override the upstream's mode.

## Sub-features

- `ecs-custom` forwards a literal subnet configured on the upstream.
- `ecs-none` sends no ECS when the mode is `none` (the default).
- `ecs-proxy` takes the subnet from the proxy's `outbound_ip` (not in the base config).
- `ecs-local` takes the subnet from `[default] local_ip`, the public egress IP. Using `local` without `local_ip` fails at startup.

## How to get to it (user POV)

- Set `edns_client_ip` on an `[upstreams.*]` entry, on a `[[rules]]` entry, or under `[default]`. Then query a name that routes there.

## Driving it with verify.sh

Preconditions:

- `$V doctor` is all `ok`. Outbound HTTPS to `8.8.8.8` works.

- **Custom subnet reaches the upstream.** Run `$V q ecs o-o.myaddr.l.google.com TXT`. Google answers this name with what it received. The answer section has `"edns0-client-subnet 120.76.0.0/14"`, and the log shows `[rule#3 domain_keyword:myaddr] -> google via direct [ECS:120.76.0.0/14]`. Both halves are needed: the log shows what Resolute meant to send, and the TXT record shows what Google actually received.
- **Local subnet reaches the upstream.** Run `$V stop`, then `ECS_LOCAL=1 LOCAL_IP=120.76.1.1 $V launch`, then `$V q ecs-local o-o.myaddr.l.google.com TXT`. The answer has `"edns0-client-subnet 120.76.1.0/24"`, and the log shows `-> google via direct [ECS:120.76.1.1]`.
- **Local without local_ip is refused.** Run `$V stop`, then `ECS_LOCAL=1 $V launch`. Launch exits with `resolute exited during startup`, and the log has `upstream 'google' uses edns_client_ip = "local" but [default] local_ip is not set`. Run `$V stop` afterwards.
- **No ECS by default.** Rule #1 has no ECS. Run `$V q ecs-none example.com A`. The log shows `[ECS:none]`.

## Gotchas

- Only Google's servers answer `o-o.myaddr.l.google.com` with an ECS echo. Through Cloudflare or AliDNS the name routes but proves nothing about ECS.
- `dns.google` did not resolve from this machine. The base config uses `https://8.8.8.8/dns-query` instead.
