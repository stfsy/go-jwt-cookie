#!/bin/bash

set -euo pipefail

# Run fuzz tests for SetCookie
go test -fuzz=FuzzSetCookie -fuzztime=60s

# Run fuzz tests for ValidateRequest
go test -fuzz=FuzzValidateRequest -fuzztime=60s

# Run fuzz tests for round trip
go test -fuzz=FuzzRoundTrip -fuzztime=60s

# Run with race detector for shorter time
go test -fuzz=FuzzSetCookie -race -fuzztime=20s
go test -fuzz=FuzzValidateRequest -race -fuzztime=20s
go test -fuzz=FuzzRoundTrip -race -fuzztime=20s
