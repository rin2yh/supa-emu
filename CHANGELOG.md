# Changelog

## [v0.1.10](https://github.com/rin2yh/supa-emu/compare/v0.1.9...v0.1.10) - 2026-12-26

- chore(deps): update actions/setup-go action to v6.5.0 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/24
- chore(deps): update golangci/golangci-lint-action action to v9.3.0 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/30
- chore(deps): update goreleaser/goreleaser-action action to v7.3.0 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/32
- chore(deps): update songmu/tagpr action to v1.21.2 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/33
- fix(deps): update module golang.org/x/crypto to v0.58.0 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/34
- chore(deps): update actions/checkout action to v7 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/35
- chore(deps): update songmu/tagpr action to v1.21.3 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/38
- chore(deps): update actions/setup-go action to v7 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/36
- chore(deps): update dependency ubuntu to v26 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/37
- chore(deps): update songmu/tagpr action to v1.21.4 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/39
- chore(deps): update songmu/tagpr action to v1.22.0 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/40
- fix(deps): update module golang.org/x/crypto to v0.59.0 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/41
- chore(deps): update actions/setup-go action to v7.1.0 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/42
- fix(deps): update module github.com/golang-jwt/jwt/v5 to v5.4.0 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/43
- fix(deps): update module golang.org/x/crypto to v0.60.0 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/44
- fix(deps): update module golang.org/x/crypto to v0.61.0 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/45
- fix(deps): update module golang.org/x/crypto to v0.62.0 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/46
- chore(deps): update songmu/tagpr action to v1.22.1 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/47
- chore(deps): update golangci/golangci-lint-action action to v10 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/48

## [v0.1.9](https://github.com/rin2yh/supa-emu/compare/v0.1.8...v0.1.9) - 2026-10-22
- chore: add Renovate with a 7-day minimum release age by @rin2yh in https://github.com/rin2yh/supa-emu/pull/20
- chore(renovate): enable automerge by @rin2yh in https://github.com/rin2yh/supa-emu/pull/26
- chore(deps): update actions/checkout action to v6.1.0 by @renovate[bot] in https://github.com/rin2yh/supa-emu/pull/23

## [v0.1.8](https://github.com/rin2yh/supa-emu/compare/v0.1.7...v0.1.8) - 2026-07-14
- feat(auth): return production-GoTrue-compatible invalid_credentials error on password grant by @rin2yh in https://github.com/rin2yh/supa-emu/pull/18

## [v0.1.7](https://github.com/rin2yh/supa-emu/compare/v0.1.6...v0.1.7) - 2026-07-13
- fix(auth): return JSON body on UnlinkIdentity success by @rin2yh in https://github.com/rin2yh/supa-emu/pull/16

## [v0.1.6](https://github.com/rin2yh/supa-emu/compare/v0.1.5...v0.1.6) - 2026-07-13
- feat(oauth): emulate OAuth round trip, identity seed, and unlink DELETE by @rin2yh in https://github.com/rin2yh/supa-emu/pull/12
- test: rename remaining t.Run case names to English by @rin2yh in https://github.com/rin2yh/supa-emu/pull/15

## [v0.1.5](https://github.com/rin2yh/supa-emu/compare/v0.1.4...v0.1.5) - 2026-07-12
- feat(identities): add linkIdentity authorize endpoint by @rin2yh in https://github.com/rin2yh/supa-emu/pull/10

## [v0.1.4](https://github.com/rin2yh/supa-emu/compare/v0.1.3...v0.1.4) - 2026-07-04
- feat(passkeys): add user-scoped list and delete endpoints by @rin2yh in https://github.com/rin2yh/supa-emu/pull/8

## [v0.1.3](https://github.com/rin2yh/supa-emu/compare/v0.1.2...v0.1.3) - 2026-07-03
- fix(passkeys): return token response at top level from authentication/verify by @rin2yh in https://github.com/rin2yh/supa-emu/pull/6

## [v0.1.2](https://github.com/rin2yh/supa-emu/compare/v0.1.1...v0.1.2) - 2026-07-03
- ci: OS をバージョン固定し Actions を SHA pin by @rin2yh in https://github.com/rin2yh/supa-emu/pull/3
- feat(auth): add Supabase passkey emulator (passwordless login + WebAuthn MFA) by @rin2yh in https://github.com/rin2yh/supa-emu/pull/5

## [v0.1.1](https://github.com/rin2yh/supa-emu/compare/v0.1.0...v0.1.1) - 2026-05-29

## [v0.1.0](https://github.com/rin2yh/supa-emu/commits/v0.1.0) - 2026-05-29
