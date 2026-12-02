# Resolute

Resolute is a DNS proxy that picks an upstream for each query by domain and GeoIP rules and forwards it over DoH or DoT, directly or through a proxy.

## Language

**Egress IP**:
The public address the internet sees for a connection: the user's own broadband address for a direct connection, or the proxy's `outbound_ip` for a proxied one.
_Avoid_: local IP, LAN IP

**ECS mode**:
Which address a query carries as EDNS Client Subnet: `none`, `local`, `proxy`, or a fixed subnet.
_Avoid_: EDNS client IP

**Local ECS mode**:
The ECS mode that sends the egress IP of the direct connection, as configured in `[default] local_ip`. It is never auto-detected.
_Avoid_: machine IP mode

**Proxy ECS mode**:
The ECS mode that sends the egress IP of the proxy the query goes through.

**Client**:
The address a query came from, with an IPv4-mapped IPv6 address read as plain IPv4.
_Avoid_: device, source

**Query record**:
What Resolute keeps about one answered query: who asked, what was asked, how it was routed or whether the cache answered, the reply, and how long it took.
_Avoid_: query log entry, stat

**Query log**:
Every query record within the retention period, newest first and searchable by domain or client.
_Avoid_: history, stats database

**Dashboard**:
Totals and rankings computed from the query log over a time range; it keeps no data of its own.
_Avoid_: statistics, stats page
