# header-scout

A small command-line inspector for HTTP response headers and redirect chains. It helps site owners and developers spot a few common response-header gaps without pretending to perform a complete penetration test or security audit.

## Install

Requires Python 3.10 or newer. No third-party runtime packages are required.

```sh
python -m pip install .
header-scout https://example.com
```

Run without installing:

```sh
python -m header_scout https://example.com --json
```

## What it checks

- Final HTTP status and redirect chain.
- HSTS on the final HTTPS response (it does not report HSTS missing on plain HTTP, where browsers ignore it).
- `X-Content-Type-Options: nosniff`.
- An enforcing `Content-Security-Policy` on HTML responses, not just a report-only policy.
- Frame protection via CSP `frame-ancestors` or a recognized `X-Frame-Options` value on HTML responses.
- `Referrer-Policy` and `Permissions-Policy` presence.

Findings are marked `PASS`, `WARNING`, or `INFO`. Non-HTML responses skip HTML-specific CSP and framing checks. An HTTP response that returns a 404 is still a valid response and is reported as such.

## Safety and scope

The tool makes one GET request, asks for a one-byte range, reads response headers, and closes the response without consuming the body. It follows up to ten HTTP redirects. TLS certificate verification remains enabled. URLs with embedded username/password credentials and non-HTTP schemes are rejected. Request timeouts are bounded to 1–30 seconds.

This is not a vulnerability scanner, does not inspect application code, does not test cookies or authentication, and does not validate whether a complex CSP is actually safe. A header's presence alone is not proof of correct configuration. Review each policy for the needs of the specific site.

## Options

```text
header-scout URL [--timeout 1..30] [--json]
```

If the scheme is omitted, HTTPS is assumed. The default timeout is eight seconds. Exit codes: `0` no warnings, `1` one or more warnings, `2` invalid URL or request failure.

## Development

```sh
python -m unittest discover -s tests -v
```

The tests use a local HTTP server; they do not depend on external websites. They cover redirects, 404 responses, HTML versus JSON checks, URL validation, and header policy classification.

## References

- [OWASP HTTP Security Response Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [OWASP Secure Headers Project](https://secure-headers-project.owasp.org/response-headers/)

## License

MIT. See [LICENSE](LICENSE).

Frame checks look for a directive with a source list and flag a bare wildcard. These checks do not validate the full CSP grammar. Duplicate HSTS max-age directives are flagged.
