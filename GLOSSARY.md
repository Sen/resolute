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
