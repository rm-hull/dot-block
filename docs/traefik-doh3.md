# DoH over HTTP/3 through Traefik

The deployment serves DoT Block's existing `/dns-query` endpoint to clients over HTTP/3 using Traefik as the TLS and HTTP/3 ingress. DoT Block continues to receive ordinary HTTP requests on its existing listener; it does not need an HTTP/3/QUIC listener or a TLS certificate for this setup.

## Traefik ingress

The current Traefik configuration already defines the `websecure` entrypoint on `:443`, enables HTTP/3 with `http3: {}`, and uses the `letsencrypt` TLS certificate resolver. HTTP/3 requires UDP 443 to be published in addition to the existing TCP 443 mapping. The Traefik service in the docker compose should include:

```yaml
ports:
  - "80:80"
  - "443:443"
  - "443:443/udp"
```

Keep both mappings: TCP 443 continues to serve HTTPS, and UDP 443 allows HTTP/3 clients to connect. Ensure UDP 443 is also allowed by any host or cloud firewall, then apply the Compose change from the `hetzner-cloud` deployment directory:

```bash
docker compose up -d traefik
```

Traefik terminates TLS at `websecure` using the `letsencrypt` resolver. No TLS configuration or UDP port is needed on the DoT Block container.

## DoT Block routing

The existing `dot-block-public` router matches `dns.hz-nbg1.destructuring-bind.org` on `websecure` and forwards to `dot-block-svc`, whose backend target is DoT Block's HTTP port 80. The router does not rewrite the URL path, so requests to `https://dns.hz-nbg1.destructuring-bind.org/dns-query` reach the existing DoT Block route as `/dns-query`.

The endpoint behavior is unchanged:

- Wire-format GET: `GET /dns-query?dns=<base64url-encoded-DNS-message>`.
- Wire-format POST: `POST /dns-query` with the raw DNS message and `Content-Type: application/dns-message`.
- JSON-style GET: `GET /dns-query?name=<domain>&type=<record-type>` with `Accept: application/dns-json`.

Clients that support HTTP/3 can use the same DoH URL and request formats; clients may also use HTTPS over TCP 443. Existing integration coverage exercises wire-format GET and POST against the HTTP backend, and handler tests cover the JSON-style GET. This guide describes the Traefik configuration and does not assert that a live Traefik instance has been exercised end to end.

## Verify HTTP/3

Before testing with curl, check its build features:

```bash
curl -V
```

The `Features` list must include `HTTP3` for `--http3-only` to work. A message such as `the installed libcurl version does not support this` means that the selected curl binary was built without HTTP/3 support; it does not indicate a problem with DoT Block or Traefik. Install or select a curl build whose `curl -V` output includes `HTTP3`, then run the DoH request with `--http3-only` so it cannot silently fall back to HTTP/2.

Alternatively, on macOS or Linux, use a Chromium-based browser to verify the negotiated protocol:

1. Open `https://dns.hz-nbg1.destructuring-bind.org/` and open Developer Tools.
2. In the **Network** panel, enable the **Protocol** column and clear the request list.
3. In the **Console**, run this same-origin DoH JSON query:

   ```javascript
   fetch("/dns-query?name=example.com&type=A", {
     headers: { Accept: "application/dns-json" }
   }).then(async response => ({
     status: response.status,
     contentType: response.headers.get("content-type"),
     body: await response.text()
   })).then(console.log)
   ```

The request should return status `200` with a JSON response, and its **Protocol** entry in the Network panel should be `h3`. If it shows `h2` or `http/1.1`, that request did not use HTTP/3; check UDP 443 exposure and firewall rules. A browser page returning an error at `/` is okay as long as it loads from this origin, since the console request targets `/dns-query` directly.