# API reference

All types are in the `Plugin.Maui.Biometric` namespace.

## `BiometricAuthenticationService`

```csharp
public static class BiometricAuthenticationService
{
    public static IBiometric Default { get; }
}
```

The platform implementation of `IBiometric`, created once on first use. Register it in dependency injection with `builder.Services.AddSingleton<IBiometric>(BiometricAuthenticationService.Default);`.

## `IBiometric`

```csharp
public interface IBiometric
{
    Task<BiometricHwStatus> GetAuthenticationStatusAsync(AuthenticatorStrength authStrength = AuthenticatorStrength.Strong);
    Task<AuthenticationResponse> AuthenticateAsync(AuthenticationRequest request, CancellationToken token);
    Task<BiometricType[]> GetEnrolledBiometricTypesAsync();
    bool IsPlatformSupported { get; }
}
```

| Member | Description |
| --- | --- |
| `GetAuthenticationStatusAsync(authStrength)` | Whether biometric authentication can run now. `authStrength` is used on Android only. See [status values by platform](platform-behavior.md#getauthenticationstatusasync). |
| `AuthenticateAsync(request, token)` | Shows the system prompt and returns the result. Failures are returned in the response, not thrown, except for a missing `Title` on [iOS and macOS](platform-behavior.md#ios-and-macos). Cancelling `token` dismisses the prompt on Android, iOS and macOS. |
| `GetEnrolledBiometricTypesAsync()` | The biometric types available on the device. See [results by platform](platform-behavior.md#getenrolledbiometrictypesasync). |
| `IsPlatformSupported` | `true` on Android, iOS, Mac Catalyst and Windows; `false` on other target frameworks. |

## `AuthenticationRequest`

| Property | Type | Description |
| --- | --- | --- |
| `Title` | `string` | Prompt title on Android; the reason text in the prompt on iOS and macOS. Required on both. Not used on Windows. |
| `Subtitle` | `string` | Prompt subtitle. Android only. |
| `NegativeText` | `string` | Cancel button text. Android only; required when `AllowPasswordAuth` is `false`. |
| `Description` | `string` | Prompt description on Android; the prompt message on Windows. |
| `AllowPasswordAuth` | `bool` | Let the user fall back to the device credential (PIN, pattern, password, passcode). Not used on Windows. Default `false`. |
| `AuthStrength` | `AuthenticatorStrength` | Required biometric class. Android only. Default `Strong`. |

The string properties have no default value (`null`). Set the ones your platforms require.

## `AuthenticationResponse`

| Property | Type | Description |
| --- | --- | --- |
| `Status` | `BiometricResponseStatus` | `Success` or `Failure`. |
| `AuthenticationType` | `AuthenticationType` | How the user authenticated, where the platform reports it. |
| `ErrorMsg` | `string` | Failure details; `null` or empty on success. |

## Enums

### `BiometricResponseStatus`

`Failure`, `Success`.

### `AuthenticationType`

| Value | Meaning |
| --- | --- |
| `Unknown` | Not reported. Always the value on iOS and macOS. |
| `DeviceCreds` | Android: the user entered the device credential. |
| `Biometric` | Android: the user used a biometric. |
| `WindowsHello` | Windows Hello (any method it offered). |

### `AuthenticatorStrength` (Android only)

| Value | Meaning |
| --- | --- |
| `Strong` | Class 3 biometrics (default). |
| `Weak` | Class 2 or Class 3 biometrics. |

The classes are defined in the [Android compatibility definition](https://source.android.com/docs/security/features/biometric/measure).

### `BiometricHwStatus`

| Value | Meaning |
| --- | --- |
| `Success` | Biometric authentication can run. |
| `NoHardware` | The device has no biometric hardware. |
| `Unavailable` | Hardware is present but cannot be used right now. |
| `Unsupported` | Not supported by the OS version or disabled by policy. |
| `NotEnrolled` | No biometric is enrolled. |
| `PresentButNotEnrolled` | Android: hardware is present but the OS reports nothing enrolled. |
| `Failure` | The status could not be determined. |
| `LockedOut` | Defined but not currently returned on any platform. |

### `BiometricType`

`None`, `Fingerprint`, `Face`, `WindowsHello`.
