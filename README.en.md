# GeoShield

**v1.1.0** adds an account-free public activity timer for affected Japanese native addresses. Each address-family task runs every 1,200 seconds. It sends up to five GETs covering Tokyo Station in Google Search and Maps, Japanese Google News, Google About and a connectivity check. Native IP echoes, Chrome Variations and YouTube Music are recorded separately. The journal counts public visits, observations and formal correction submissions independently.

Three persistent timers fired automatically on two Japanese VPS hosts. Their first runs produced 15 public visits, 12 observations and zero formal submissions. The IPv6-only host used IPv6 DNS and denied IPv4 egress. Whether this activity shortens long-term misclassification remains unproven. [Install, pause or remove the timer](docs/PUBLIC-ACTIVITY.md) · [Separate correction workflow](docs/GOOGLE-CORRECTION.md)

GeoShield monitors product-specific IP region mismatches and keeps selected HTTPS services available through verified exits. Its recovery worker observes the original public address independently of client routing. [中文使用说明](README.md)

**Full protection.** Bind the native IPv4 and IPv6 probes, configure the target country and a verified WARP or owned standby, and point a client at the authenticated CONNECT entry. The embedded Google domain list selects protected traffic. Other supported sites use native egress.

**Recovery only.** Configure the affected native family and use that same outlet for authority checks. The field deployment restricts the service and its DNS to IPv6. The healthy IPv4 stays available for the owner's existing services.

The two-node Japan field trial verified client routing, Android FlClash access and controlled failover. An operator generated a reply in both Gemini Web and AI Studio; AI Studio required a device check. Neither prevention nor recovery of an IP classification is guaranteed. WARP addresses can change, repeat or be restricted. An empty pool can leave protected services unavailable. No longitudinal control study has established recovery efficacy. The supported field scope is hostname-based HTTPS over TCP port 443. Existing TCP connections may need to reconnect. General UDP, QUIC, HTTP/3, production ingress integration and physical ARM64 hardware remain outside full acceptance.

See [field results](docs/FIELD.md) and the [operations guide](docs/OPERATIONS.md). Released under the MIT license; third-party notices accompany the source.
