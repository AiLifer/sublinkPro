[简体中文](proxy-gateway.zh-CN.md) | English

[Guide index](../README.en.md)

# Proxy Gateway

The proxy gateway forwards client traffic through nodes stored in SublinkPro. Beyond local SOCKS5, HTTP, and Mixed listeners, it can run as a **public encrypted relay gateway** with 8 encrypted inbounds — **VLESS Reality**, **VLESS TLS (WS / TCP)**, **Shadowsocks (SS-2022 / AEAD)**, **Hysteria2**, **Trojan**, **VMess**, **TUIC v5**, and **AnyTLS** — and export client-ready links and subscriptions.

- **Listeners** define the inbound protocol, bind address/port, and optional Docker public host/port mapping. Listener IDs can be renamed in place while automatically updating linked gateway subscriptions and migrating runtime state.
- **Routing policies** define candidate node selection, failover, sticky sessions, and optional multi-hop chaining (`respectNodeDialer`).
- **Independent accounts / credentials** bind each identity to a routing policy and automatically provision a strong password, UUID, and SS-2022 user keys so **multiple accounts on a single port** route independently and expand into separate subscription nodes.
- **Subscriptions** package selected encrypted listeners and accounts into a token-gated `/c/gateway?token=...` endpoint compatible with Clash, Mihomo, Sing-box, V2Ray, and Surge.

## Public relay mode (multi-protocol encrypted inbounds)

To deploy SublinkPro as a front relay on a Docker public VPS:

1. **Set the public host**: Open **System Settings → Proxy gateway → Listeners**, enter the default **Public host / domain** (or click **Use current host**), turn on **Enable proxy gateway**, and select **Save and apply**.
2. **Create routing policies and accounts**:
   - Create per-region or per-purpose policies under **Routing** (for example `japan` and `us-unlock`).
   - Under **Access → Independent accounts**, create an account for each egress profile with an optional **Display / node label**. A strong password, UUID, and SS-2022 128/256-bit keys are provisioned automatically.
3. **Create encrypted listeners**:
   - Click **New listener**, choose a public encrypted protocol, and bind `0.0.0.0`:

| Protocol | Docker port transport | UDP forwarding | Highlights |
| --- | --- | --- | --- |
| **VLESS Reality** (`vless`) | TCP | Supported (UDP via TCP) | Certificate-free X25519 + Short ID; no host UDP port needed |
| **VLESS TLS (WS / TCP)** (`vless_ws`) | TCP | Supported (UDP via TCP/TLS) | Supports WebSocket (CDN/reverse proxy with native 0-RTT `ed=2048`) or direct TCP (`xtls-rprx-vision` flow) with self-signed or custom PEM TLS (disable client Mux padding and TCP Brutal) |
| **Shadowsocks** (`shadowsocks`) | TCP + UDP (UDP optional) | Supported (native UDP, toggleable) | Recommends SS-2022 (`2022-blake3-aes-128-gcm` / `256-gcm`) for native multi-user |
| **Hysteria2** (`hysteria2`) | UDP (QUIC) | Supported (native QUIC/UDP) | High-loss acceleration; self-signed exports `pinSHA256`, custom PEM omits pin for safe renewals |
| **Trojan** (`trojan`) | TCP | Supported (UDP via TLS/TCP) | TCP or WebSocket + TLS with per-account passwords; no host UDP port needed |
| **VMess** (`vmess`) | TCP | Supported (UDP via TCP) | Defaults to AEAD + WebSocket (avoids self-signed cert issues); supports no outer TLS or CA-issued custom PEM TLS |
| **TUIC v5** (`tuic`) | UDP (QUIC) | Supported (native QUIC/UDP) | Per-account UUID + password auth with BBR/CUBIC/New Reno and `native`/`quic` UDP relay (self-signed mode locks `allow_insecure=1`) |
| **AnyTLS** (`anytls`) | TCP | Supported (UoT over TLS/TCP) | Traffic padding for anti-detection; relays UDP via UoT without opening host UDP ports |

   - Local `SOCKS5`, `HTTP`, and `Mixed` listeners forward TCP only (**UDP is not supported**). The Listeners, Overview, and Quick Relay UIs display per-listener UDP capability badges (`Native UDP`, `UDP via TCP`, or `TCP only`).
   - If Docker maps a different host port, fill in **Public mapped port**. Copy the generated TCP/UDP `ports:` snippet from the **Docker VPS port mapping helper** in **Overview**.
4. **Export links or share a gateway subscription**:
   - Click **Node links** on any encrypted listener to copy individual URIs or scan QR codes.
   - Open **Subscriptions → New gateway subscription** to combine listeners and accounts, preview all expanded nodes live, and share `/c/gateway?token=...` (auto-detects client UA or accepts `&client=clash|mihomo|sing-box|v2ray|surge`).

> [!NOTE]
> Candidate selection automatically excludes outbound nodes matching the gateway's own enabled bind or public endpoints to prevent routing loops. Encrypted-only deployments do not require legacy shared SOCKS5 credentials.

### One-click relay from the Nodes list

When landing nodes are already imported in **Nodes**, you can provision a relay directly without manually creating routing profiles and accounts across settings tabs:

1. Click **Quick relay** on a single node row (or mobile details panel), or multi-select landing nodes and click **Quick relay** in the batch toolbar.
2. When multiple nodes are selected, they default to a **merged auto-routing pool** (`smart` load balancing + sticky sessions) and can be switched to **one relay per node**; default names follow `中转-<node>-<timestamp>` and can be customized inline.
3. Choose existing enabled encrypted listeners (pre-selected by default) or expand **Also create a new encrypted listener** inline (keys and self-signed certificates are generated automatically). Submitting hot-reloads the gateway and displays the ready-to-copy client links, QR codes, and any new Docker `ports:` snippet right in the dialog.

## Set up a local listener (SOCKS5 / HTTP / Mixed)

1. As an administrator, open **System Settings → Proxy gateway**. The gateway starts disabled. Its initial SOCKS5 listener has the ID `default` and uses `127.0.0.1:1080`. You can edit it in place.
2. Under **Access → Shared authentication**, turn on **Require username/password**. Set the shared username to `test` and choose a password. Use these proxy credentials in the client.
3. Under **Listeners**, enable an entry. The examples use a **Mixed** listener on `127.0.0.1:7890` with **Require authentication** and `default` as its default routing policy.
4. Under **Routing**, choose an available outbound node or configure the candidate pool for the default policy. In **Listeners**, turn on **Enable proxy gateway**, select **Save and apply**, then verify the listener is running in **Overview**.

| Inbound protocol | Client proxy address | Supported requests |
| --- | --- | --- |
| SOCKS5 | `socks5h://127.0.0.1:7890` (curl) | SOCKS5 TCP CONNECT to domains and IPv4 or IPv6 addresses |
| HTTP | `http://127.0.0.1:7890` | Ordinary HTTP requests and CONNECT tunnels to HTTPS sites |
| Mixed | Either address above, on the same port | SOCKS5 and HTTP |

With `socks5h://`, curl sends the destination hostname to the proxy. For an HTTP listener, use an `http://` proxy address even when the destination is an HTTPS site. HTTP CONNECT preserves TLS between the client and the destination. The gateway supports SOCKS5 TCP CONNECT and HTTP/1.x. Inbound TLS, HTTP/2, HTTP Upgrade (including WebSocket), and SOCKS5 UDP/BIND are unsupported.

Use `127.0.0.1` when the client shares the gateway's loopback interface. Non-loopback listeners require authentication. SOCKS5 username/password authentication and HTTP Basic send client credentials to the gateway without encryption. Use a trusted private network or a secure tunnel.

## Choose a routing policy by username

On a listener that requires authentication, use any of these shared username formats with the same password from **Shared authentication**.

| Client username | Routing policy | Sticky key in client-based modes |
| --- | --- | --- |
| `test` | The listener's default routing policy. If the listener's default is set to `japan`, plain `test` uses `japan`. | For the built-in `default` policy, uses the sticky key set in **Advanced routing**. For a custom policy assigned to the listener, uses the client IP. |
| `test@japan` | The policy with ID `japan`. | Uses the client IP seen by the gateway. Clients behind the same NAT share a binding if they reach the gateway with the same IP. |
| `test@japan.user01` | The same `japan` policy. | Uses `user01` as the client identifier. Within the same listener and policy, the identifier can reuse its binding after the client's IP changes. |
| `test@default` | The built-in `default` policy, even if the listener defaults to a custom policy. | Uses the client IP regardless of the sticky-key setting for the plain shared username. Use `test@default.user01` for identifier-based affinity. |

After `@`, use the enabled policy's **Profile ID**, such as `japan`. Its display name can be “Japan egress”. An ID is 1–32 characters, starts with a letter or digit, and uses lowercase letters, digits, underscores, or hyphens. An unknown or disabled policy or an incorrect password causes authentication to fail. An HTTP proxy returns `407 Proxy Authentication Required`. A listener with authentication disabled always uses its default routing policy.

If clients need separate passwords, create an account such as `reporter` under **Access → Proxy accounts** and assign it to `japan`. Enter `reporter` and that account's own password in the client. The gateway checks for an independent account first. In client-based sticky modes, the independent account supplies the sticky key. The `user01` suffix on a shared username is a client-chosen identifier. Other clients with the same shared credentials can use the same identifier. HTTP Basic usernames cannot contain a colon.

## Enable sticky sessions

- **Built-in `default` policy**. Open **Routing → Default routing policy → Advanced routing**, turn on **Enable sticky sessions**, and select **Client IP**, **Proxy username**, or **Destination domain / IP** before saving and applying. With **Proxy username**, all clients that supply the same plain shared username share a binding.
- **Custom policy**. Create or edit a policy under **Routing → Custom policies**. Turn on **Enable sticky sessions**, select **Account / client IP** or **Destination domain / IP**, set the **Sticky TTL (seconds)**, and save. In **Account / client IP** mode, `test@japan.user01` and `test@japan.user02` keep separate bindings within the same listener and policy.

**Destination domain / IP** uses the full hostname or literal IP supplied by the client. For example, `http://example.com/a` and `https://example.com:8443/b` share one binding within the same listener and policy, even when different clients or accounts make the requests. Subdomains, different literal IPs, and a hostname versus its resolved IP each have separate bindings.

The first successful outbound dial records the node for the sticky key. The TTL can be **60–604800 seconds** and defaults to **1800 seconds** in the form. Each successful outbound dial refreshes the TTL. For example, with a 600-second TTL, a successful dial after five minutes extends the binding for ten minutes from that dial. After expiry, the next connection selects a node using the policy again and may pick the same one. Bindings are scoped to each listener and routing policy. SOCKS5 and HTTP on the same Mixed listener can reuse the same binding.

A sticky session gives priority to an **outbound node**. If that node leaves the candidate pool, is skipped due to health or cooldown, or fails to dial, the gateway can try another candidate within the attempt limit. The next successful dial updates the binding. Stopping, restarting, or reapplying the gateway clears its in-memory bindings. **Specific node** mode does not use sticky sessions, including when fallback is enabled.

Subscription refreshes preserve a node's gateway health, connection counters, and eligible sticky bindings when its ID and outbound configuration stay the same. A change to the dialed configuration, such as a new port or credential, starts fresh state for that configuration. Open connections continue on their original outbound.

## Verify policies and egress with curl

Under **Custom policies**, create and enable a policy with the ID `japan`. Filter countries/regions to Japan, select **Round-robin nodes**, enable sticky sessions with **Account / client IP**, and set the TTL to **600 seconds**. Use at least two available candidates to observe how separate sessions are routed. Replace `your-shared-password` and `your-account-password` with the passwords you configured. The curl option `--proxy-user` (short form `-U`) supplies credentials to the proxy. The option `--noproxy ''` prevents a `NO_PROXY` environment setting from bypassing it.

```bash
# SOCKS5 with the listener's default policy
curl --noproxy '' -fsS --proxy socks5h://127.0.0.1:7890 \
  --proxy-user 'test:your-shared-password' https://api.ipify.org

# HTTPS over the HTTP proxy, explicitly selecting japan with client-IP affinity
curl --noproxy '' -fsS --proxy http://127.0.0.1:7890 \
  --proxy-user 'test@japan:your-shared-password' https://api.ipify.org
```

Each iteration starts a fresh curl process. The first two requests use the same identifier and should prefer the same available outbound node. The third uses `user02`, selects a node independently, and remembers its own result.

```bash
for proxy_user in test@japan.user01 test@japan.user01 test@japan.user02; do
  printf '%s → ' "$proxy_user"
  curl --noproxy '' -fsS --proxy socks5h://127.0.0.1:7890 \
    --proxy-user "$proxy_user:your-shared-password" https://api.ipify.org
  printf '\n'
done
```

Two identities can select the same node, and different nodes can share a public IP. To confirm which node a request used, check the policy and node under **Monitor → Active connections** while the request is open, or compare each node's successful forwarding count under **Node load**.

If you enabled the independent account `reporter` and assigned it to `japan`, use it to reach an ordinary HTTP site. This command can use the same Mixed port as the HTTPS example.

```bash
curl --noproxy '' -fsS --proxy http://127.0.0.1:7890 \
  --proxy-user 'reporter:your-account-password' http://example.com
```

## Candidate pools, retries, and monitoring

- **Combine filters**. A node must match every configured filter across groups, sources, protocols, countries/regions, and tags. Within a filter, any selected value can match. For example, choosing Japan and the tags `stable` and `low-latency` returns Japanese nodes with either tag. Tag names match exactly, including case. An empty filter allows all values.
- **Choose a selection strategy**. Best available node uses active-probe latency when available. Smart load balancing (P2C) weighs measured or stored latency, active connections, and consecutive failures. Use round-robin to cycle the first choice for new sessions. To prefer a specific node with failover, choose **Specific node**, turn on **Try other nodes if the specific node fails**, and allow at least two attempts. Candidate-pool filters apply to fallback nodes.
- **Retry outbound dials**. The gateway allows 1–5 candidate attempts, each with its own dial timeout. It can retry while dialing, before any application data is forwarded. An HTTP error from the destination does not trigger a dial retry. Every request on an HTTP keep-alive connection authenticates and selects a route again.
- **Monitor health and limit connections**. Under **Monitor → Node load**, enable active health checks, run a check immediately, or filter results by listener and candidate policy. Failed probes exclude nodes while usable alternatives remain. Under **Listeners → Connection limits**, set the active-connection limit per listener and per client IP, idle timeout, and maximum connection duration. **Monitor → Active connections** shows the listener, actual protocol, destination, policy, and node, and lets you disconnect one or all active connections.

### Interface preview

![Proxy gateway overview](../../images/proxy-gateway/overview-dark.png)

![SOCKS5, HTTP, and Mixed listeners](../../images/proxy-gateway/listeners.png)

![Node load and health](../../images/proxy-gateway/monitor-dark.png)

[Mixed listener editor on mobile](../../images/proxy-gateway/mixed-mobile-dark.png) · [Light-mode monitoring](../../images/proxy-gateway/monitor-light.png)
