# GeoShield

**v1.2.0** adds a clean-room Go **20-minute periodic active maintenance engine** (`geoshield recovery maintain`, MIT licensed) with a built-in daemon and systemd timer templates, `flock` anti-overlap locking, random slot jitter (0–180s), strict native IPv4/IPv6 source binding (aborting immediately on echo mismatch with zero default-route fallback), weighted Google / Trust public activity modules (default 70/30, city-center coordinate jitter in Maps queries, local Search/News/204, bound redirect following, rotating browser UA and regional `Accept-Language`, and HTTP 429 / unusual-traffic circuit breaking), followed by isolated Chrome Variations / YouTube Music / YouTube region probes. [Active maintenance guide](docs/ACTIVE-MAINTENANCE.md) · [Example config](examples/maintenance.json)

**v1.1.0** retains the standalone `public-activity` command and separate formal correction workflow. [Legacy public-activity guide](docs/PUBLIC-ACTIVITY.md) · [Separate correction workflow](docs/GOOGLE-CORRECTION.md)

GeoShield monitors product-specific IP region mismatches and keeps selected HTTPS services available through verified exits. Its recovery worker observes the original public address independently of client routing. [中文使用说明](README.md)

**Full protection.** Bind the native IPv4 and IPv6 probes, configure the target country and a verified WARP or owned standby, and point a client at the authenticated CONNECT entry. The embedded Google domain list selects protected traffic. Other supported sites use native egress.

**Recovery only.** Configure the affected native family and use that same outlet for authority checks. The field deployment restricts the service and its DNS to IPv6. The healthy IPv4 stays available for the owner's existing services.

The two-node Japan field trial verified client routing, Android FlClash access and controlled failover. An operator generated a reply in both Gemini Web and AI Studio; AI Studio required a device check. Neither prevention nor recovery of an IP classification is guaranteed. WARP addresses can change, repeat or be restricted. An empty pool can leave protected services unavailable. No longitudinal control study has established recovery efficacy. The supported field scope is hostname-based HTTPS over TCP port 443. Existing TCP connections may need to reconnect. General UDP, QUIC, HTTP/3, production ingress integration and physical ARM64 hardware remain outside full acceptance.

See [field results](docs/FIELD.md) and the [operations guide](docs/OPERATIONS.md). Released under the MIT license; third-party notices accompany the source.
