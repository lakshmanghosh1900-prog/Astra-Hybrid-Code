# Astra Mobile (W9.7 React Native / Expo client)

Optional React Native + Expo Android/iOS client for the Astra Coder backend
contract. The workspace is an implementation artifact only: it does **not**
authorize release, Stage 17, production deployment or app-store publication,
and every authorization flag is locked `false`.

## Layout

- `src/core/` — platform-independent TypeScript contracts: canonical SHA-256
  backend contract digest, scoped secure storage/session lifecycle, tenant
  partitions with request fencing, ordered session wipe, durable offline queue
  with circuit breaker and quarantine, push payload routing, deep-link
  authorization and an API client that checks contract/scope drift.
- `src/native/` — Expo adapters: `expo-secure-store` (Android Keystore /
  EncryptedSharedPreferences and iOS Keychain via Expo), per-scope
  `expo-sqlite` databases (`astra_{tenant}_{identity}.db`), and
  `expo-notifications` / `expo-linking` handlers.
- `android/` — Expo prebuild Android project (`com.astra.mobile`). Native
  Kotlin bridges under `app/src/main/java/com/astra/mobile/security/` implement
  Keystore AES-GCM storage, scoped SQLite metadata validation and deep-link
  authorization. Android backup is disabled.
- `ios/` — Expo bare template Xcode project (`AstraMobile`, bundle
  `com.astra.mobile`, `astra://` URL scheme) with Swift Keychain and SQLite
  bridge sources under `AstraMobile/Security/`.
- `tests/core.test.ts` — Node test suite for the platform-independent core.

## Local verification

```sh
cd mobile
npm ci
npm run typecheck
npm test
```

The committed `package-lock.json` pins dependencies.

## Contract parity

The shared backend contract is:

- `api_version`: `v1`
- `auth_scheme`: `bearer+jwt`
- `rbac_model`: `role-capability`
- `tenant_model`: `authenticated-actor-tenant`

Its canonical SHA-256 digest is
`2a15145ed3e512a082bbb6987b6eccf312d3ae1f999af1def3ccc00cf8a9decb`; both the
Python `BackendContract.seal(...)` and the TypeScript
`sealBackendContract()` are tested against that same value. `/api/v1/session`
returns the same contract metadata and the client rejects drift or any
non-false authorization flag.

## Evidence limits

This environment has no JDK/Android SDK/`adb`/Gradle daemon and no macOS/Xcode,
so real Android/iOS builds and device/simulator runs have **not** been
performed. Those evidence items remain missing and `V2-G03` / `V2-G08` remain
`BLOCKED`; the mobile candidate remains **GATED** until real build and
device/simulator evidence is collected and reviewed. App-store publication
requires separate explicit human approval.
