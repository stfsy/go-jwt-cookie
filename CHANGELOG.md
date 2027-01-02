# Changelog

## [2.0.0](https://github.com/stfsy/go-jwt-cookie/compare/v1.5.0...v2.0.0) (2027-01-02)


### ⚠ BREAKING CHANGES

* Redesigns module as github.com/stfsy/go-jwt-cookie/v2 delegating all JWT cryptography, JWKS rotation, and claims validation to github.com/stfsy/go-jwt v1.0.1 (asymmetric only, Go 1.27+).

### Features

* redesign go-jwt-cookie as v2 on top of go-jwt ([8012d5d](https://github.com/stfsy/go-jwt-cookie/commit/8012d5d919c48f8c36b63e46bd012cae90c6df34))


### Bug Fixes

* restore workflow body and trigger on main, release branches, and PRs to main [skip ci] ([ccfae09](https://github.com/stfsy/go-jwt-cookie/commit/ccfae09fce92a48d2e9b18ca018cf3ac3a867e88))
* restore workflow body and trigger on main, release branches, and PRs to main [skip ci] ([b8e0b81](https://github.com/stfsy/go-jwt-cookie/commit/b8e0b814a441386d795fdf8a9ed9b2b6647f5b0c))
* **test:** skip invalid UTF-8 inputs in FuzzRoundTrip ([0590c52](https://github.com/stfsy/go-jwt-cookie/commit/0590c522a638ce604bc1639915f98cd72be9f2e9))


### Miscellaneous Chores

* **ci:** fix stale workflow cron, messages, and permissions [skip ci] ([27a6d7a](https://github.com/stfsy/go-jwt-cookie/commit/27a6d7a91fca1327b2379e6fe9d655e49033e5bd))

## [1.5.0](https://github.com/stfsy/go-jwt-cookie/compare/v1.4.0...v1.5.0) (2026-12-09)


### Features

* **cookie:** add per-call max age and clearing ([4207270](https://github.com/stfsy/go-jwt-cookie/commit/42072704204fd0bc326e44ecfdd704f6d039b322))


### Miscellaneous Chores

* **ci:** remove versioning config ([92e01ae](https://github.com/stfsy/go-jwt-cookie/commit/92e01ae8d9e7ef575b83523c5115c83ad43bdf24))
* **deps:** bump github.com/golang-jwt/jwt/v5 from 5.3.1 to 5.4.0 ([a4e953c](https://github.com/stfsy/go-jwt-cookie/commit/a4e953cf6a027f3582634c165efdf08c2f9f5811))
* **deps:** bump github.com/golang-jwt/jwt/v5 from 5.3.1 to 5.4.0 ([966919a](https://github.com/stfsy/go-jwt-cookie/commit/966919ad59791eef28c6f37d0d1d9d19f340248f))
* standardize release-please and stale workflows ([2e095e1](https://github.com/stfsy/go-jwt-cookie/commit/2e095e112694e5cfce14aebd2f68f8915f0c0189))
* standardize release-please and stale workflows ([337429c](https://github.com/stfsy/go-jwt-cookie/commit/337429cd71b520ea7bb2e6d1981f0108c5fdda98))

## [1.4.0](https://github.com/stfsy/go-jwt-cookie/compare/v1.3.0...v1.4.0) (2026-10-04)


### Features

* strictly validate cookie configuration ([94f24fe](https://github.com/stfsy/go-jwt-cookie/commit/94f24fe854d35b33b2aef57f33218a8d6ce4e2a8))

## [1.3.0](https://github.com/stfsy/go-jwt-cookie/compare/v1.2.0...v1.3.0) (2026-04-09)


### Features

* copy validation and signing keys ([2d8e885](https://github.com/stfsy/go-jwt-cookie/commit/2d8e8852ce4b93731489c38c59d6602bfec51ab9))

## [1.2.0](https://github.com/stfsy/go-jwt-cookie/compare/v1.1.0...v1.2.0) (2026-04-09)


### Features

* update claim requirements ([d35a937](https://github.com/stfsy/go-jwt-cookie/commit/d35a93718aecac23245c0881caeacea881f76e85))

## [1.1.0](https://github.com/stfsy/go-jwt-cookie/compare/v1.0.0...v1.1.0) (2025-10-27)


### Features

* return types jwt.MapClaims ([9774101](https://github.com/stfsy/go-jwt-cookie/commit/9774101f7bb19e3b57e56596388a7d48dbaae467))

## 1.0.0 (2025-10-27)


### Features

* add keyid to jwt header and use it to lookup validation key fast ([fcdda44](https://github.com/stfsy/go-jwt-cookie/commit/fcdda44a4987c39f77c242c77ae03e6eeeb0c532))
* add RSA and ECDSA algorithm support for JWT signing ([ee8401d](https://github.com/stfsy/go-jwt-cookie/commit/ee8401d14704f1ee162624db7a8f91f8f69051c4))
* add salt to computed hmac key id ([57abb70](https://github.com/stfsy/go-jwt-cookie/commit/57abb708a7a7ebabd3c42a429a944b1ce321ed85))
* add security improvements ([cf4502b](https://github.com/stfsy/go-jwt-cookie/commit/cf4502b8abfd9dcda9475c23acdb0d1c78505b20))
* add typesafe methods for each algorithm ([7143162](https://github.com/stfsy/go-jwt-cookie/commit/714316238d1dbe3e435fbcd7053d6e1e9f4f4db2))
* add withLeway option to counter clock skew ([ed5c57b](https://github.com/stfsy/go-jwt-cookie/commit/ed5c57b332b081c42753355e184b177ce298a82c))
* allow only alphanumeric (more or less) claims ([d1c9589](https://github.com/stfsy/go-jwt-cookie/commit/d1c9589c6dd0db608c5ea6df5d686337f6ca8e02))
* cache parser instance ([8f809c6](https://github.com/stfsy/go-jwt-cookie/commit/8f809c6c1976f35b096f45896ff833e7fc17a2df))
* **cookie:** add GetClaimsOfValid, key rotation, and fuzz tests ([f3ecfe4](https://github.com/stfsy/go-jwt-cookie/commit/f3ecfe450839b7882fb5fb6c33dbea2463f82754))
* improve config defaults and add additional validation ([afefb59](https://github.com/stfsy/go-jwt-cookie/commit/afefb59e4c5a3cff975e45c476bd6669b9dc81a7))
* increase kid length and add salt to hmac key ([635b5c8](https://github.com/stfsy/go-jwt-cookie/commit/635b5c82402409fb095578dd314512039d56d1ea))
* keep validation keys in separate variables to speed up validation ([86a5bd0](https://github.com/stfsy/go-jwt-cookie/commit/86a5bd042e3780de6d573d40346f5f8658f9357f))
* pre allocate claims map ([51450de](https://github.com/stfsy/go-jwt-cookie/commit/51450de594f563c0be2e23cbc9444fb2ee691999))
* require hmac salt for hmac algorithms ([df5fab3](https://github.com/stfsy/go-jwt-cookie/commit/df5fab3e83deafbffe09871e4595d32a5d70f8b1))
* return claims map directly, do not copy ([827cc64](https://github.com/stfsy/go-jwt-cookie/commit/827cc64982dae01881e47a78a6ad5b3edfac80ab))
* support cookie prefixes ([1934215](https://github.com/stfsy/go-jwt-cookie/commit/193421528ac9ae226fe6c7c8365a8a83e2fc0d6f))
