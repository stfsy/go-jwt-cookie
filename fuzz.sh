#!/bin/bash

set -euo pipefail

# Run fuzz tests
go test -fuzz=FuzzSetCookie -fuzztime=30s
go test -fuzz=FuzzValidateRequest -fuzztime=30s
go test -fuzz=FuzzRoundTrip -fuzztime=30s
go test -fuzz=FuzzRawCookieHeader -fuzztime=30s
go test -fuzz=FuzzNewCookieManager -fuzztime=30s
go test -fuzz=FuzzSanitizeLogValue -fuzztime=30s

# Run with race detector for shorter time
go test -fuzz=FuzzSetCookie -race -fuzztime=15s
go test -fuzz=FuzzValidateRequest -race -fuzztime=15s
go test -fuzz=FuzzRoundTrip -race -fuzztime=15s
go test -fuzz=FuzzRawCookieHeader -race -fuzztime=15s
go test -fuzz=FuzzNewCookieManager -race -fuzztime=15s
go test -fuzz=FuzzSanitizeLogValue -race -fuzztime=15s
