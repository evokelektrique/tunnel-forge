<p align="center">
  <img src="resources/logo/tf-xxxhdpi.png" alt="TunnelForge logo" width="160">
</p>

<h1 align="center">TunnelForge</h1>

<p align="center">
  L2TP/PPTP VPN for modern Android.
</p>

<p align="center">
  <a href="https://github.com/evokelektrique/tunnel-forge/actions/workflows/ci.yml" style="text-decoration: none;">
    <img alt="CI" src="https://img.shields.io/github/actions/workflow/status/evokelektrique/tunnel-forge/ci.yml?branch=main&label=CI">
  </a>
  <a href="https://hosted.weblate.org/engage/tunnel-forge/"><img src="https://hosted.weblate.org/widget/tunnel-forge/svg-badge.svg" alt="Translation status"></a>
  <a href="https://github.com/evokelektrique/tunnel-forge/actions/workflows/codeql.yml" style="text-decoration: none;">
    <img alt="CodeQL" src="https://img.shields.io/github/actions/workflow/status/evokelektrique/tunnel-forge/codeql.yml?branch=main&label=CodeQL">
  </a>
  <a href="https://github.com/evokelektrique/tunnel-forge/releases/latest" style="text-decoration: none;">
    <img alt="Latest Release" src="https://img.shields.io/github/v/release/evokelektrique/tunnel-forge?display_name=tag&label=Release">
  </a>
  <a href="https://github.com/evokelektrique/tunnel-forge/releases" style="text-decoration: none;">
    <img alt="Downloads" src="https://img.shields.io/github/downloads/evokelektrique/tunnel-forge/total?label=Downloads">
  </a>
  <a href="https://github.com/evokelektrique/tunnel-forge/blob/main/LICENSE" style="text-decoration: none;">
    <img alt="License GPL-3.0" src="https://img.shields.io/github/license/evokelektrique/tunnel-forge?label=License">
  </a>
</p>

<p align="center">
  <a href="https://f-droid.org/packages/io.github.evokelektrique.tunnelforge/">
    <img
      src="https://f-droid.org/badge/get-it-on.svg"
      alt="Get it on F-Droid"
      height="80"
    >
  </a>
</p>
<p align="center">
  <a href="https://hosted.weblate.org/engage/tunnel-forge/"><img src="https://hosted.weblate.org/widget/tunnel-forge/287x66-grey.png" alt="Translation status"></a>
</p>

<p align="center">
  <a href="#overview">Overview</a> •
  <a href="#screenshots">Screenshots</a> •
  <a href="#install">Install</a> •
  <a href="#development">Development</a> •
  <a href="#security--privacy">Security</a> •
  <a href="#feedback">Feedback</a> •
  <a href="#licensing">Licensing</a>
</p>

## Overview

Android 12 removed the old built-in L2TP and PPTP VPN options. A lot of offices, schools, universities, and private networks still have them in place.

TunnelForge is an Android client for those setups, supporting Android 9 and newer. It connects to existing L2TP/PPTP servers while adding proxy-only mode, split tunneling, custom DNS, and profile subscriptions across modern and older Android devices.

### Key features

- Supports PPTP (root required) and L2TP with optional IPsec (IKEv1)
- Full-device VPN mode
- Proxy-only mode with local HTTP and SOCKS5 listeners
- Per-app routing (Inclusive and Exclusive)
- Multiple profiles with credential storage
- Subscriptions for adding multiple profiles and keeping them up-to-date
- [Share links](docs/share_links.md)
- Connection status and detailed logs
- Custom DNS supporting UDP, TCP, TLS and HTTPS
- Variable MTU

## Screenshots

<table>
  <tr>
    <td align="center" width="33%">
      <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/1.jpg" alt="TunnelForge home screen" width="260">
    </td>
    <td align="center" width="33%">
      <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/2.jpg" alt="TunnelForge profile editor" width="260">
    </td>
    <td align="center" width="33%">
      <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/3.jpg" alt="TunnelForge settings and routing" width="260">
    </td>
  </tr>
</table>

## Install

### F-Droid

[<img src="https://f-droid.org/badge/get-it-on.svg" alt="Get it on F-Droid" height="80">](https://f-droid.org/packages/io.github.evokelektrique.tunnelforge/)

Install TunnelForge from F-Droid to receive updates through your F-Droid client.

### GitHub Releases

You can also download the latest APK directly from
[GitHub Releases](https://github.com/evokelektrique/tunnel-forge/releases/latest)
for manual installation.

> TunnelForge is only the client; you still need access to a compatible
L2TP/IPsec server.
## Development

### Requirements

- Flutter with Dart `3.11+`
- Go `1.25.9+` for the Android gVisor userspace networking module
- Android SDK configured for Flutter Android builds
- Android NDK and CMake
- Android `minSdk 28` (Android 9) or newer

### Setup

```sh
flutter pub get
cd android/gvisor
go mod download
cd ../..
```

Run the app on a connected Android device or emulator:

```sh
flutter run
```

Share-link grammar and subscription format are documented in [docs/share_links.md](docs/share_links.md).

<details>
<summary>Platform-specific prerequisites</summary>

**Linux**

Install Android Studio or `sdkmanager` for the Android NDK and CMake. Install Go and Ninja using your package manager.

**macOS**

Install Android Studio or `sdkmanager` for the Android NDK and CMake. Install native tools using Homebrew:

```sh
brew install go cmake ninja
```

**Windows**

Install Android NDK and CMake through Android Studio SDK Manager. Install Go using the installer or:

```powershell
winget install GoLang.Go
```

Gradle runs native tasks without Make or Bash.

</details>

### Common Workflows

Run Dart and Flutter commands from the repository root.

<details>
<summary>Formatting, analysis, tests, and builds (Linux and macOS)</summary>

```sh
dart format lib test
flutter analyze
flutter test

cd android
./gradlew :app:formatAndroidNativeC
./gradlew :app:lintDebug
./gradlew :app:testDebugUnitTest
./gradlew :app:testAndroidGo
./gradlew :app:testNativeC
./gradlew :app:checkNativeC
cd ..

flutter build apk --debug
flutter build apk --release --split-per-abi
```

</details>

<details>
<summary>Formatting, analysis, tests, and builds (Windows PowerShell)</summary>

```powershell
dart format lib test
flutter analyze
flutter test

cd android
.\gradlew.bat :app:formatAndroidNativeC
.\gradlew.bat :app:lintDebug
.\gradlew.bat :app:testDebugUnitTest
.\gradlew.bat :app:testAndroidGo
.\gradlew.bat :app:testNativeC
.\gradlew.bat :app:checkNativeC
cd ..

flutter build apk --debug
flutter build apk --release --split-per-abi
```

</details>

<details>
<summary>Release signing configuration</summary>

Release signing reads the root `.env` file on every OS.

1. Copy the template:

   ```sh
   cp .env.example .env
   ```

   In PowerShell:

   ```powershell
   Copy-Item .env.example .env
   ```

2. Set exactly one of:
   - `TUNNEL_FORGE_ANDROID_KEYSTORE_PATH`
   - `TUNNEL_FORGE_ANDROID_KEYSTORE_BASE64`

3. Configure the keystore password, key alias, and key password.

For one-off environment variables:

```sh
export NAME=value
```

In PowerShell:

```powershell
$env:NAME = 'value'
```

Signed APKs are written to:

```text
build/app/outputs/flutter-apk/
```

</details>

## Security & Privacy

- VPN credentials are stored on-device with `flutter_secure_storage`.
- Debug logs stay local, and sensitive tokens are redacted before display or sharing.
- No analytics or crash-reporting SDKs are included in this repo.

## Translations

Want to help make TunnelForge available in more languages? Contributions are always welcome! Help improve an existing translation or bring TunnelForge to a new language.

**[Contribute translations on Weblate](https://hosted.weblate.org/engage/tunnel-forge/)**

<p align="center">
  <a href="https://hosted.weblate.org/engage/tunnel-forge/">
    <img
      src="https://hosted.weblate.org/widget/tunnel-forge/multi-auto.svg"
      alt="TunnelForge translation status"
    >
  </a>
</p>

## Feedback

Use GitHub Issues or [Telegram channel](https://t.me/TunnelForge) for bugs, feature requests or general feedback. Use the export button and bring your logs file (in full) when submitting an issue.

## Licensing

This project is licensed under `GPL-3.0-only`. See [LICENSE](LICENSE).
