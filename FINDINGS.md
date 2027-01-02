# Security Audit Findings — `github.com/stfsy/go-jwt-cookie/v2`

**Audit Date:** 2027-01-02  
**Scope:** All Go source files, tests, and `go.mod`/`go.sum` in `github.com/stfsy/go-jwt-cookie/v2` (and integration with `github.com/stfsy/go-jwt v1.0.1`).  
**Reviewer:** Go Security Architect (`golang-security-architect`)

---

## Summary

| Severity | Count | Open | Fixed | Accepted / Deferred |
| :--- | :---: | :---: | :---: | :---: |
| **Critical** | 0 | 0 | 0 | 0 |
| **High** | 0 | 0 | 0 | 0 |
| **Medium** | 4 | 0 | 3 | 1 |
| **Low** | 4 | 0 | 3 | 1 |
| **Info** | 3 | 0 | 3 | 0 |
| **Total** | **11** | **0** | **9** | **2** |

### Findings Index

| ID | Severity | Title | Status |
| :--- | :--- | :--- | :--- |
| `SEC-01` | **Medium** | Case-Sensitive Cookie Prefix Validation Bypasses RFC 6265bis Case-Insensitive Browser Enforcement | `Fixed` |
| `SEC-02` | **Medium** | Missing `Cache-Control: no-store` on `SetCookie` / `ClearCookie` Risks Session Hijacking via Shared Caches | `Fixed` |
| `SEC-03` | **Medium** | Incomplete `Domain`, `Path`, `SameSite`, and Name-Length Validation Allows Silent Attribute Dropping/Mutation by `net/http` | `Fixed` |
| `SEC-04` | **Medium** | Asymmetric ML-DSA Rejection: Enforced on Issuer Only, Not on Validator | `Accepted / Deferred` |
| `SEC-05` | **Low** | Exported `ErrorTypeJWT` Constant Is Unreachable in `ClassifyError` & Granular `ErrorType` Exposure Risk | `Fixed` |
| `SEC-06` | **Low** | Unbounded `r.URL.Path` / `r.Method` / `err.Error()` in `logAuthFailure` & Unicode Line Separators | `Fixed` |
| `SEC-07` | **Low** | `DefaultCookieName = "jwt_token"` Lacks `__Host-` Prefix | `Accepted / Deferred` |
| `SEC-08` | **Low** | Default `MaxAge` (1h) Mismatches `go-jwt`'s `DefaultTokenTTL` (15m) | `Fixed` |
| `SEC-09` | **Info** | `ValidateRequest(nil)` Wraps `ErrMissingCookie` Instead of `ErrInvalidConfig` | `Fixed` |
| `SEC-10` | **Info** | CSRF Threat-Model Guidance When Lowering `SameSite` or Operating with Subdomains | `Fixed` |
| `SEC-11` | **Info** | `net/http` `Cookie` Header Parsing Differential & Wire-Level Fuzz Coverage | `Fixed` |

---

## Detailed Findings

### `SEC-01` — Case-Sensitive Cookie Prefix Validation Bypasses RFC 6265bis Case-Insensitive Browser Enforcement
- **Status:** `Fixed`
- **Severity:** Medium
- **CWE:** CWE-697 (Incorrect Comparison) / CWE-1275
- **Affected Files:**
  - `cookie.go` (`validateCookiePrefixes`)
- **Description & Risk:**
  Per RFC 6265bis (§4.1.3, §5.4) and modern browsers, cookie prefixes (`__Host-`, `__Secure-`, `__Host-Http-`, `__Http-`) are matched ASCII case-insensitively. Case-sensitive `strings.HasPrefix` checks allowed mixed-case names (e.g., `__host-session`, `__HOST-session`, `__secure-session`, `__Host-HTTP-session`, `__http-session`) with conflicting options to bypass startup validation.
- **Remediation:**
  Normalized `cm.cookieName` with `strings.ToLower` before checking `__host-`, `__host-http-`, `__secure-`, and `__http-` prefixes in `validateCookiePrefixes`, and added case-insensitive unit tests in `cookie_prefix_test.go`.

---

### `SEC-02` — Missing `Cache-Control: no-store` on `SetCookie` / `ClearCookie` Risks Session Hijacking via Shared Caches
- **Status:** `Fixed`
- **Severity:** Medium
- **CWE:** CWE-524 (Use of Cache Containing Sensitive Information)
- **Affected Files:**
  - `cookie.go` (`SetCookie`, `ClearCookie`, `ensureNoStore`)
- **Description & Risk:**
  Under RFC 9111 §3, shared caches/CDNs/reverse proxies are not strictly prohibited from caching responses merely because `Set-Cookie` is present. Without `Cache-Control: no-store`, a misconfigured proxy could cache a login or token-refresh response containing a victim's session JWT cookie.
- **Remediation:**
  Added `ensureNoStore(w)` invoked in both `SetCookie` and `ClearCookie` before `http.SetCookie(w, cookie)`, preserving existing directives while ensuring `no-store` is present. Documented `Cache-Control: private, no-store` guidance for authenticated handlers in `README.md`.

---

### `SEC-03` — Incomplete `Domain`, `Path`, `SameSite`, and Name-Length Validation Allows Silent Attribute Dropping/Mutation by `net/http`
- **Status:** `Fixed`
- **Severity:** Medium
- **CWE:** CWE-20 (Improper Input Validation) / CWE-614
- **Affected Files:**
  - `cookie.go` (`NewCookieManager`)
- **Description & Risk:**
  `validateCookieAttrValue` previously rejected only control characters and `;`. Invalid `Domain` values (e.g., with port), non-ASCII or relative `Path` values, invalid `SameSite` enum values, or oversized cookie names/attributes passed startup validation and were silently altered or dropped by `net/http` at runtime.
- **Remediation:**
  In `NewCookieManager`, enforced leading `/` on non-empty `Path`, validated `SameSite` against known `http.SameSite` constants, validated a probe `*http.Cookie` via `probe.Valid()`, and verified `len(probe.String()) < MaxCookieBytes`.

---

### `SEC-04` — Asymmetric ML-DSA Rejection: Enforced on Issuer Only, Not on Validator
- **Status:** `Accepted / Deferred`
- **Severity:** Medium
- **CWE:** CWE-757 / CWE-327 (Inconsistent Algorithm Policy)
- **Affected Files:**
  - `cookie.go` (`NewCookieManager`, `ValidateRequest`)
  - `README.md`
- **Description & Risk:**
  `NewCookieManager` rejects `ML-DSA-*` issuers because post-quantum signatures exceed browser cookie limits, but `gojwt.Validator` does not currently expose `AllowedAlgorithms()`, so a Validator-only `CookieManager` cannot fail fast on ML-DSA configuration at startup (and compact `ML-DSA-44` tokens could fit under 4096 bytes if a validator shares a JWKS and `typ` with bearer services).
- **Remediation:**
  Documented in `README.md` that cookie validators should explicitly configure `ValidatorConfig.AllowedAlgorithms` (excluding ML-DSA) and a dedicated `HeaderType` (e.g., `"sess+jwt"` distinct from `"at+jwt"`). Startup enforcement on `Validator` is deferred until `go-jwt` exposes `AllowedAlgorithms()`.

---

### `SEC-05` — Exported `ErrorTypeJWT` Constant Is Unreachable in `ClassifyError` & Granular `ErrorType` Exposure Risk
- **Status:** `Fixed`
- **Severity:** Low
- **CWE:** CWE-755 / CWE-209 (Information Exposure Through an Error Message)
- **Affected Files:**
  - `errors.go` (`ErrorType`, `ClassifyError`)
  - `middleware.go` (`ErrorHandler`)
- **Description & Risk:**
  `ErrorTypeJWT` was exported but never returned by `ClassifyError`, which forwards `gojwt.ClassifyError(err)` values directly. Additionally, `ErrorHandler` lacked a warning against echoing `errType` or `err.Error()` directly to HTTP clients.
- **Remediation:**
  Removed the unreachable `ErrorTypeJWT` constant, documented `ClassifyError` forwarding behavior in `errors.go`, and added a security note on `ErrorHandler` advising generic 401 responses to clients.

---

### `SEC-06` — Unbounded `r.URL.Path` / `r.Method` / `err.Error()` in `logAuthFailure` & Unicode Line Separators
- **Status:** `Fixed`
- **Severity:** Low
- **CWE:** CWE-117 (Log Injection) / CWE-400 (Log Amplification DoS)
- **Affected Files:**
  - `middleware.go` (`logAuthFailure`, `sanitizeLogValue`)
- **Description & Risk:**
  Unauthenticated 401 requests logged unbounded `r.URL.Path` strings at `WARN` level (enabling log amplification), and `sanitizeLogValue` did not strip Unicode line/paragraph separators (`U+2028`, `U+2029`) or BiDi override runes.
- **Remediation:**
  Capped logged fields (`method` <= 16 bytes, `path` <= 256 bytes, `errMsg` <= 512 bytes) and stripped `U+2028`, `U+2029`, and BiDi control runes (`U+202A..U+202E`, `U+2066..U+2069`) in `sanitizeLogValue`.

---

### `SEC-07` — `DefaultCookieName = "jwt_token"` Lacks `__Host-` Prefix
- **Status:** `Accepted / Deferred`
- **Severity:** Low
- **CWE:** CWE-384 (Session Fixation) / CWE-565
- **Affected Files:**
  - `cookie.go` (`DefaultCookieName`)
  - `README.md`
- **Description & Risk:**
  Without a `__Host-` or `__Host-Http-` prefix, a compromised sibling subdomain could toss a `Domain`-scoped cookie of the same name.
- **Remediation:**
  Retained `"jwt_token"` as the default so callers who configure `WithDomain` or `WithPath` are not unexpectedly rejected, while documenting the `__Host-Http-` recommendation prominently in `cookie.go` and `README.md`.

---

### `SEC-08` — Default `MaxAge` (1h) Mismatches `go-jwt`'s `DefaultTokenTTL` (15m)
- **Status:** `Fixed`
- **Severity:** Low
- **CWE:** CWE-613 (Insufficient Session Expiration)
- **Affected Files:**
  - `cookie.go` (`DefaultMaxAge`, `SetCookie`)
  - `options.go` (`WithMaxAge`, `WithMaxAgeFromToken`)
- **Description & Risk:**
  `DefaultMaxAge` (3600s) outlived `gojwt.DefaultTokenTTL` (15m) by 45 minutes, causing browsers to keep sending expired JWTs.
- **Remediation:**
  Aligned `DefaultMaxAge` to `900` seconds (15 minutes) and added `WithMaxAgeFromToken()` to derive each cookie's `Max-Age` directly from `ExpiresAt - IssuedAt`.

---

### `SEC-09` — `ValidateRequest(nil)` Wraps `ErrMissingCookie` Instead of `ErrInvalidConfig`
- **Status:** `Fixed`
- **Severity:** Info
- **CWE:** CWE-755
- **Affected Files:**
  - `cookie.go` (`ValidateRequest`)
  - `errors.go` (`ClassifyError`)
- **Description & Risk:**
  `ValidateRequest(nil)` previously returned `ErrMissingCookie` (logged at `WARN` as `missing_cookie`) instead of `ErrInvalidConfig` (logged at `ERROR` as `internal`), inconsistent with `SetCookie(nil, ...)` and `ClearCookie(nil)`.
- **Remediation:**
  Changed `ValidateRequest(nil)` to return `ErrInvalidConfig` and mapped `ErrInvalidConfig` to `ErrorTypeInternal` in `ClassifyError`.

---

### `SEC-10` — CSRF Threat-Model Guidance When Lowering `SameSite` or Operating with Subdomains
- **Status:** `Fixed`
- **Severity:** Info
- **CWE:** CWE-352 (Cross-Site Request Forgery)
- **Affected Files:**
  - `README.md`
- **Description & Risk:**
  `Middleware` authenticates via cookies and does not validate CSRF tokens or `Origin`/`Sec-Fetch-Site` headers; lowering `SameSite` or hosting untrusted subdomains creates CSRF exposure on state-changing endpoints.
- **Remediation:**
  Documented CSRF threat-model guidance in `README.md`, recommending pairing state-changing routes with Go's `http.CrossOriginProtection` or synchronizer CSRF tokens.

---

### `SEC-11` — `net/http` `Cookie` Header Parsing Differential & Wire-Level Fuzz Coverage
- **Status:** `Fixed`
- **Severity:** Info
- **CWE:** Defense in Depth
- **Affected Files:**
  - `cookie_fuzz_test.go` (`FuzzRawCookieHeader`)
- **Description & Risk:**
  Wire-level `Cookie` header parsing (multiple `Cookie` headers, quoted values, semicolons, duplicate names) was not directly fuzzed.
- **Remediation:**
  Added `FuzzRawCookieHeader` in `cookie_fuzz_test.go` to fuzz raw `Cookie` headers directly against `ValidateRequest`.
