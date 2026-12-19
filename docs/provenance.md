# Artifact provenance — Rheidon+ 2.1.7 XAPK

## Source

- Downloaded from APKPure (third-party mirror):
  `https://d.apkpure.net/b/XAPK/rheidonTech.com?version=latest`
- Stored at `artifacts/rheidon-plus-2.1.7.xapk` (63 MB).
- APKPure is **not** the vendor's official store. Treat the APK as untrusted: do not log
  into a real Rheidon cloud account with it. Use the official Google Play / vendor build for
  account login; use this artifact only for protocol research and offline analysis.

## File hashes (SHA-256)

| File | SHA-256 |
| --- | --- |
| `artifacts/rheidon-plus-2.1.7.xapk` | `72a8a579d99e6074714c43a997fe49f5886b9fadf9e234fd358f883ed668cc05` |
| `rheidonTech.com.apk` (base) | `bcd931f907a7b4918ffe34de4b795716a1170b2a79767ff27e873db234015e23` |
| `config.arm64_v8a.apk` | `97c9df2bba37afb4ab153d9474d62f11f2da9b1b7684ac49115e45394fe2d36f` |
| `config.en.apk` | `a70d2e50c7a4ba7d9344e99f4553f88e470b963119225b6f925f1b3edf357281` |
| `config.xxhdpi.apk` | `e44322c9d790d7eab25418f7df9e23e77a77e3734f4221de2e35bc97ffcb70d0` |

## XAPK metadata (`manifest.json`)

- `package_name`: `rheidonTech.com`
- `name`: `Rheidon+`
- `version_name`: `2.1.7`, `version_code`: `217`
- `min_sdk_version`: `25`, `target_sdk_version`: `36`
- Splits: base, `config.arm64_v8a`, `config.en`, `config.xxhdpi`

## Signing certificate (`apksigner verify --print-certs`)

All four APKs verify with v2 + v3 signatures (base has no v1; splits also have v1) and are
signed by the same single certificate:

- Subject / Issuer: `CN=Android, OU=Android, O=Google Inc., L=Mountain View, ST=California, C=US`
- Serial: `db59024ff4a00a3af59cc6a7ba38263d12256d0a`
- Validity: 2025-04-08 → 2055-04-08
- Certificate SHA-256: `147b106a1c1e2d43d63cee123b18e6464bec0e6234041ddb97531c55351b5a4b`
- Certificate SHA-1: `1b1727396ba59e236f687c093a8b7682c561effd`
- Public key: RSA 4096-bit, SHA-256 `7169452eb4396e2a16e4b5ec664b60657fe0ecfdae198ff2cacab3514c3bf3b1`
- Source stamp signer: same DN, different cert
  (SHA-256 `3257d599a49d2c961a471ca9843f59d341a405884583fc087df4237b733bbd6d`)

Note: the certificate is self-signed with a generic Google-style DN rather than an
identifiable Rheidon certificate. This is not proof of authenticity from Rheidon; combined
with the APKPure source it reinforces the recommendation not to enter real credentials into
this build. The bundle's API endpoints (`api.rheidon-tech.com`, `zbphp.zhongbenzx.com`) were
read statically only; nothing was sent to them during analysis. (Only the field kit's
`cloud` commands, using the official app account, contact `api.rheidon-tech.com` /
`mqtt.rheidon-tech.com`.)

## Extracted analysis artifacts (not committed; in `/tmp`)

- Base APK extracted to `/tmp/rheidon-base`
- JS bundle: `/tmp/rheidon-base/assets/apps/__UNI__CF8BE54/www/app-service.js`
- Prettified bundle: `/tmp/app-service.pretty.js`
- Extracted regions: `/tmp/pro.txt` (`pages/tabBar/ble/Pro.vue`), `/tmp/productPro.txt`
  (`pages/deviceHome/productPro.vue`), `/tmp/panel_session.txt`
  (`common/ble/bleChargerBle.js`), `/tmp/product.txt` (`pages/deviceHome/product.vue`)
