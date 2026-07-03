# Legal test targets

Sites you may scan **without prior arrangement** — either self-hosted (you control them) or public
apps whose operators have *published* permission to scan them. Everything else needs explicit
written authorization; that's the whole point of the allowlist + consent gate.

## Self-host (safest — full control, zero legal risk)

Best for demos and for exercising the versioned software fingerprint.

| Target | Run it | Good for |
|--------|--------|----------|
| **DVWA** | the wizard's "use the built-in DVWA test site" checkbox | Confirmed active findings (SQLi, XSS, …) |
| **WordPress** | `docker run -d -p 8081:80 wordpress` | The versioned fingerprint (`WordPress:x.y.z`, plugins, PHP) + the tag-targeted nuclei run |
| **OWASP Juice Shop** | `docker run -d -p 3010:3000 bkimminich/juice-shop` | Modern JS app |
| **OWASP WebGoat / Mutillidae / bWAPP** | Docker images | Classic deliberately-vulnerable apps |

> The SSRF guard blocks private IPs, so a self-hosted container must be reachable the way DVWA is
> (on the scanner's Docker network), or exposed on a public address.

## Public sanctioned targets — verified reachable + fingerprintable from the scanner

Tested from inside the nuclei container (DNS + TCP connect + `tech-detect`). Scan **gently** — these
are shared community resources.

| Target | Scheme | Fingerprint |
|--------|--------|-------------|
| `scanme.nmap.org` | http | Apache 2.4.7 / Ubuntu (+ SSH) — Nmap's official target |
| `google-gruyere.appspot.com` | https | Google's web-security codelab |
| `zarefaazezi.com` | https | WordPress 6.9.1, WooCommerce, PHP 8.1.34, LiteSpeed |
| `testasp.vulnweb.com` | **http** (443 filtered) | Microsoft-IIS 8.5, classic ASP — Acunetix |
| `testaspnet.vulnweb.com` | **http** | ASP.NET / IIS — Acunetix |
| `rest.vulnweb.com` | http | Apache 2.4.25 / PHP 7.1.26 — Acunetix |
| `brokencrystals.com` | https | Bootstrap-based vulnerable demo — NeuraLegion |
| `zero.webappsecurity.com` | http | Apache-Coyote banking demo — HP/Micro Focus |
| `public-firing-range.appspot.com` | https | Google's XSS/scanner test app (minimal stack) |
| `xss-game.appspot.com` | https | Google's XSS game |

## Known-good but not reachable from this sandbox

Legitimate targets that resolved but whose port 80 timed out from *this* environment (likely a
network-path/allowlist quirk here, not the sites). Re-test from the real host before ruling them out:

- `testphp.vulnweb.com`, `testhtml5.vulnweb.com` (Acunetix)
- `demo.testfire.net` (IBM AltoroMutual — also has long-standing hosting instability)

## Not OK

Any third-party site without explicit written permission — even a "read-only" info scan.
