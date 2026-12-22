# Platform behavior

What each part of the API does on each platform.

## `AuthenticateAsync`

### Android

Uses AndroidX `BiometricPrompt`.

| Request property | Effect |
| --- | --- |
| `Title` | Prompt title. Must not be empty. |
| `Subtitle` | Prompt subtitle. |
| `Description` | Prompt description. |
| `NegativeText` | Cancel button text. Must not be empty when `AllowPasswordAuth` is `false`. |
| `AllowPasswordAuth` | `true`: the prompt also offers the device PIN, pattern or password, and shows no cancel button. |
| `AuthStrength` | `Strong`: Class 3 biometrics. `Weak`: Class 2 or Class 3. |

- `Strong` together with `AllowPasswordAuth = true` is not supported by Android 9 and 10 (API 28–29); the request fails there. Use `Weak` on those versions to offer the device credential.
- An empty `Title`, or an empty `NegativeText` without `AllowPasswordAuth`, makes the request fail before the prompt is shown.
- `AuthenticationType` is `Biometric` or `DeviceCreds`.
- A single unrecognized fingerprint or face does not end the request; the prompt stays open until the user succeeds, cancels, or Android locks biometrics out. Those end states return `Failure` with the Android error code in `ErrorMsg`.
- Cancelling `token` dismisses the prompt and returns `Failure`.
- Call from the UI thread.

### iOS and macOS

Uses `LocalAuthentication` (`LAContext`).

| Request property | Effect |
| --- | --- |
| `Title` | The reason text shown in the prompt. **Always set it**: the system rejects an empty or `null` reason, and the plugin does not handle that error. |
| `AllowPasswordAuth` | `true`: policy `DeviceOwnerAuthentication`, so the passcode is offered as a fallback. `false`: biometrics only, and the "Enter Password" fallback button is hidden. |
| `Subtitle`, `NegativeText`, `Description`, `AuthStrength` | Not used. |

- Face ID requires `NSFaceIDUsageDescription` in `Info.plist`; without it the request fails with an error that names the key.
- `AuthenticationType` is always `Unknown`.
- If biometrics cannot be evaluated (none enrolled, locked out, no hardware), the request fails without a prompt and `ErrorMsg` includes the system reason.
- Cancelling `token` dismisses the prompt and returns `Failure`.
- The prompt is started on the main thread automatically.

### Windows

Uses Windows Hello (`UserConsentVerifier`).

| Request property | Effect |
| --- | --- |
| `Description` | The message shown in the Windows Hello prompt. |
| `Title`, `Subtitle`, `NegativeText`, `AllowPasswordAuth`, `AuthStrength` | Not used. Windows Hello decides which methods it offers (face, fingerprint, PIN). |

- `AuthenticationType` is `WindowsHello`.
- `token` is not observed: the Windows Hello prompt cannot be cancelled from code.
- If Windows Hello is not available, the request fails with "Biometric authentication is not available on this device."

## `GetAuthenticationStatusAsync`

| Result | Android | iOS / macOS | Windows |
| --- | --- | --- | --- |
| `Success` | Biometrics of the requested strength can be used | Biometrics can be used | Windows Hello is available |
| `NoHardware` | No biometric hardware | — | No Windows Hello device |
| `Unavailable` | Hardware currently unavailable | Biometrics cannot be used now (not enrolled, locked out, or no hardware) | Device busy |
| `Unsupported` | Not supported for this strength or OS version | — | Disabled by policy |
| `NotEnrolled` | Nothing enrolled | Rare: biometrics usable but no biometry type reported | Windows Hello not set up for the user |
| `PresentButNotEnrolled` | Hardware present but the OS reports nothing enrolled (some devices report this incorrectly) | — | — |
| `Failure` | No current activity, or any other result | No passcode set (device-owner authentication unavailable) | Any other result |

`authStrength` is used on Android only.

On iOS and macOS, "not enrolled" and "locked out" both return `Unavailable`. Use `AllowPasswordAuth = true` if the passcode should still work in those cases.

## `GetEnrolledBiometricTypesAsync`

| Platform | Result |
| --- | --- |
| Android | If a Class 2 or Class 3 biometric can be used: `Face` (Android 10+, when the device has face hardware) and/or `Fingerprint` (when it has fingerprint hardware). Otherwise `[None]`. Android does not report which of these is enrolled, only which hardware exists. |
| iOS / macOS | `[Face]` (Face ID), `[Fingerprint]` (Touch ID), or `[None]` when biometrics can be used. **An empty array** when they cannot (none enrolled, locked out, no hardware). |
| Windows | `[WindowsHello]` when available, otherwise `[None]`. |

Treat both `[None]` and an empty array as "no usable biometric".
