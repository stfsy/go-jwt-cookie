// Package jwtcookie provides an opinionated, security-hardened HTTP cookie transport
// layer on top of github.com/stfsy/go-jwt.
//
// All JWT cryptography, key rotation (JWKS), JOSE header verification, and claims
// validation are delegated to github.com/stfsy/go-jwt. This package focuses strictly on
// HTTP cookie security semantics:
//
//   - Cookie name syntax validation (RFC 6265) and cookie prefix enforcement
//     (__Host-, __Secure-, __Host-Http-, __Http-)
//   - Strict SameSite, Secure, HttpOnly, Partitioned, Domain, Path, and MaxAge validation
//   - Browser 4096-byte cookie size budget enforcement (rejecting oversized cookies and
//     post-quantum ML-DSA issuers whose signatures exceed browser cookie limits)
//   - Duplicate cookie rejection to prevent cookie-tossing / shadowing attacks
//   - Safe cookie clearing (logout) and net/http middleware attaching validated
//     *gojwt.Claims to the request context
//
// # Separation of Issuer and Validator
//
// A CookieManager may be constructed with an Issuer only (for login/token-issuing
// services), a Validator only (for downstream services that verify session cookies using
// public JWKS without holding private signing keys), or both.
package jwtcookie
