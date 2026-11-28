# ProxyHunter Full — Windows + Android

English-language proxy scanner and profile manager for Windows and Android.

## Features

- Scans public lists for Telegram MTProto, SOCKS5, HTTP, VLESS, VMess, Trojan, and Shadowsocks entries.
- Tests MTProto TCP reachability, performs SOCKS5/HTTP CONNECT checks toward Telegram DC2, and checks V2Ray server TCP reachability.
- Sorts discovered entries by measured connection time and shows the fastest results.
- Copies one or all profiles and exports scan results to TXT on Windows.
- Saves profiles locally, opens the saved-profile manager, and deletes saved entries.
- Opens Telegram proxy links in a compatible app. V2Ray profiles are copied to the clipboard and the app attempts to launch v2rayNG or Hiddify.

## Important VPN limitation

This project does **not** embed a V2Ray/Xray/sing-box tunnel engine. For V2Ray-family profiles, ProxyHunter hands the profile to a compatible client (v2rayN on Windows, or v2rayNG/Hiddify on Android) through clipboard + app launch. The user completes the import/connection inside that client. A successful TCP reachability check is not proof that a VPN tunnel works. MTProto and SOCKS5 Telegram links are opened in a compatible Telegram client; HTTP proxies are copied for manual system/browser configuration.

Unknown public proxies are untrusted. Do not use them for sensitive accounts or traffic. Disable any active VPN while measuring latency to avoid misleading results.

## Build for Windows

Requirements: Windows 10/11 and Python 3.10 or newer.

1. Open `windows` in Command Prompt or PowerShell.
2. Run `build.bat`.
3. The executable is created at `windows/dist/ProxyHunter.exe`.

To run from source: `python app.py`.

## Build for Android

Requirements: Android Studio, JDK 17, and Android SDK platform 35.

1. Open the `android` folder in Android Studio.
2. Let Gradle sync complete.
3. Build > Build Bundle(s) / APK(s) > Build APK(s).
4. The debug APK is created at `android/app/build/outputs/apk/debug/app-debug.apk`.

The app needs internet access. For V2Ray profile handoff, install v2rayNG or Hiddify separately.

## Build both with GitHub Actions

Push this project to the `main` branch of a GitHub repository, then open Actions and run **Build ProxyHunter**. The workflow publishes two downloadable artifacts:

- `ProxyHunter-Windows` — `ProxyHunter.exe`
- `ProxyHunter-Android` — debug APK

The GitHub repository supplied in the request was empty when checked, so this ZIP contains the updated source; it has not been pushed to that repository.

## Project layout

```text
ProxyHunter/
├── .github/workflows/build.yml
├── windows/
│   ├── app.py
│   ├── hunter.py
│   ├── build.bat
│   └── requirements.txt
└── android/
    ├── app/src/main/...
    ├── build.gradle.kts
    └── settings.gradle.kts
```
