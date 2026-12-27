# Soak Gate benchmark

| App | Scan | Minutes | Seeded bug | Gate | High | Medium | Low | Info |
|---|---|---|---|---|---|---|---|---|
| ghost-active | full | 7.4 | caught | passed (1 advisory) | 0 | 6 | 8 | 9 |
| ghost | baseline | 0.8 | - | passed | 0 | 4 | 7 | 6 |
| gitea-active | full | 63.5 | MISSED | blocked | 1 | 7 | 5 | 7 |
| gitea | baseline | 0.9 | - | passed | 0 | 4 | 4 | 6 |
| grafana-active | full | 14.8 | caught | passed (1 advisory) | 0 | 3 | 6 | 7 |
| grafana | baseline | 1.0 | - | passed | 0 | 1 | 6 | 3 |
| juice-shop | full | 42.1 | caught | blocked | 3 | 7 | 7 | 8 |
| keycloak | baseline | 0.8 | - | passed | 0 | 4 | 4 | 4 |
| wordpress | baseline | 0.7 | - | blocked | 1 | 7 | 10 | 7 |

## ghost-active

- high: Source Code Disclosure - File Inclusion (5) [advisory]
- medium: Bypassing 403 (3)
- medium: CORS Misconfiguration (5)
- medium: Content Security Policy (CSP) Header Not Set (5)
- medium: Cross-Domain Misconfiguration (5)
- medium: Missing Anti-clickjacking Header (5)
- medium: Sub Resource Integrity Attribute Missing (5)
- low: Application Error Disclosure (1)
- low: Cross-Domain JavaScript Source File Inclusion (5)
- low: Cross-Origin-Embedder-Policy Header Missing or Invalid (3)
- low: Cross-Origin-Opener-Policy Header Missing or Invalid (3)
- low: Cross-Origin-Resource-Policy Header Missing or Invalid (5)
- low: Permissions Policy Header Not Set (5)
- low: Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s) (5)
- low: X-Content-Type-Options Header Missing (5)

## ghost

- medium: Content Security Policy (CSP) Header Not Set (5)
- medium: Cross-Domain Misconfiguration (1)
- medium: Missing Anti-clickjacking Header (5)
- medium: Sub Resource Integrity Attribute Missing (5)
- low: Cross-Domain JavaScript Source File Inclusion (5)
- low: Cross-Origin-Embedder-Policy Header Missing or Invalid (1)
- low: Cross-Origin-Opener-Policy Header Missing or Invalid (1)
- low: Cross-Origin-Resource-Policy Header Missing or Invalid (5)
- low: Permissions Policy Header Not Set (5)
- low: Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s) (5)
- low: X-Content-Type-Options Header Missing (5)

## gitea-active

- high: PII Disclosure (1)
- medium: Absence of Anti-CSRF Tokens (5)
- medium: Application Error Disclosure (3)
- medium: CSP: Failure to Define Directive with No Fallback (5)
- medium: CSP: Wildcard Directive (5)
- medium: CSP: style-src unsafe-inline (5)
- medium: Content Security Policy (CSP) Header Not Set (5)
- medium: Source Code Disclosure - SQL (2)
- low: Cross-Origin-Embedder-Policy Header Missing or Invalid (2)
- low: Cross-Origin-Opener-Policy Header Missing or Invalid (2)
- low: Cross-Origin-Resource-Policy Header Missing or Invalid (5)
- low: Information Disclosure - Debug Error Messages (3)
- low: Permissions Policy Header Not Set (5)

## gitea

- medium: Absence of Anti-CSRF Tokens (5)
- medium: CSP: Failure to Define Directive with No Fallback (4)
- medium: CSP: Wildcard Directive (4)
- medium: CSP: style-src unsafe-inline (4)
- low: Cross-Origin-Embedder-Policy Header Missing or Invalid (3)
- low: Cross-Origin-Opener-Policy Header Missing or Invalid (3)
- low: Cross-Origin-Resource-Policy Header Missing or Invalid (4)
- low: Permissions Policy Header Not Set (5)

## grafana-active

- high: Source Code Disclosure - File Inclusion (8) [advisory]
- medium: Bypassing 403 (4)
- medium: Content Security Policy (CSP) Header Not Set (5)
- medium: Integer Overflow Error (4)
- low: Cross-Origin-Embedder-Policy Header Missing or Invalid (2)
- low: Cross-Origin-Opener-Policy Header Missing or Invalid (2)
- low: Cross-Origin-Resource-Policy Header Missing or Invalid (5)
- low: Permissions Policy Header Not Set (5)
- low: Timestamp Disclosure - Unix (4)
- low: X-Content-Type-Options Header Missing (5)

## grafana

- medium: Content Security Policy (CSP) Header Not Set (3)
- low: Cross-Origin-Embedder-Policy Header Missing or Invalid (2)
- low: Cross-Origin-Opener-Policy Header Missing or Invalid (2)
- low: Cross-Origin-Resource-Policy Header Missing or Invalid (5)
- low: Permissions Policy Header Not Set (5)
- low: Timestamp Disclosure - Unix (3)
- low: X-Content-Type-Options Header Missing (4)

## juice-shop

- high: External Redirect (1)
- high: Off-site Redirect (1)
- high: SQL Injection (3)
- medium: Backup File Disclosure (31)
- medium: Bypassing 403 (6)
- medium: CORS Misconfiguration (5)
- medium: Content Security Policy (CSP) Header Not Set (5)
- medium: Cross-Domain Misconfiguration (5)
- medium: Missing Anti-clickjacking Header (5)
- medium: Session ID in URL Rewrite (5)
- low: Cross-Origin-Embedder-Policy Header Missing or Invalid (5)
- low: Cross-Origin-Opener-Policy Header Missing or Invalid (5)
- low: Dangerous JS Functions (3)
- low: Permissions Policy Header Not Set (5)
- low: Private IP Disclosure (1)
- low: Timestamp Disclosure - Unix (4)
- low: X-Content-Type-Options Header Missing (5)

## keycloak

- medium: CSP: Failure to Define Directive with No Fallback (2)
- medium: CSP: Wildcard Directive (2)
- medium: CSP: script-src unsafe-inline (2)
- medium: CSP: style-src unsafe-inline (2)
- low: Cross-Origin-Embedder-Policy Header Missing or Invalid (2)
- low: Cross-Origin-Opener-Policy Header Missing or Invalid (2)
- low: Cross-Origin-Resource-Policy Header Missing or Invalid (5)
- low: Permissions Policy Header Not Set (3)

## wordpress

- high: PHP Version with Known Vulnerabilities (1)
- medium: Absence of Anti-CSRF Tokens (5)
- medium: CSP: Failure to Define Directive with No Fallback (3)
- medium: CSP: Wildcard Directive (3)
- medium: CSP: script-src unsafe-inline (3)
- medium: CSP: style-src unsafe-inline (3)
- medium: Content Security Policy (CSP) Header Not Set (5)
- medium: Missing Anti-clickjacking Header (5)
- low: Cookie No HttpOnly Flag (3)
- low: Cookie without SameSite Attribute (5)
- low: Cross-Origin-Embedder-Policy Header Missing or Invalid (3)
- low: Cross-Origin-Opener-Policy Header Missing or Invalid (3)
- low: Cross-Origin-Resource-Policy Header Missing or Invalid (3)
- low: Permissions Policy Header Not Set (5)
- low: Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s) (5)
- low: Server Leaks Version Information via "Server" HTTP Response Header Field (5)
- low: Timestamp Disclosure - Unix (5)
- low: X-Content-Type-Options Header Missing (5)
