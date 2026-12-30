# Small-APK

The smallest installable APK: **~1.7 KB**.

It contains only:

- `AndroidManifest.xml` (binary AXML, package `a.b`, `targetSdkVersion=24`)
- `META-INF/MANIFEST.MF`, `CERT.SF`, `CERT.RSA` (v1 JAR signature, self-signed RSA-1024)

No dex/code, no resources, no launcher activity — so nothing to run and no
launcher icon. It installs cleanly and registers as package `a.b`; that is
the theoretical floor for a signed APK.

## Build

Requirements: Android SDK (`aapt` from build-tools + `android.jar` from a
platform), Python 3 with `cryptography` and `asn1crypto`.

```sh
pip install cryptography asn1crypto
export ANDROID_HOME=$HOME/Android/Sdk   # or ANDROID_SDK_ROOT
python build.py                        # -> dist/Small-APK.apk
```

## Release

Pushing to `main` (or pushing a `v*` tag) runs
[`.github/workflows/release.yml`](.github/workflows/release.yml), which
builds the APK and publishes it as a GitHub Release asset.
