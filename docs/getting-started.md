# Getting started

Plugin.Maui.Biometric adds biometric authentication (fingerprint, face, Face ID / Touch ID, Windows Hello) to a .NET MAUI app through a single interface, `IBiometric`.

## Install

```bash
dotnet add package Plugin.Maui.Biometric
```

| Platform | Minimum version |
| --- | --- |
| Android | API 26 (Android 8.0) |
| iOS | 15.0 |
| Mac Catalyst | 17.0 (macOS 14) |
| Windows | 10.0.17763.0 |

On other target frameworks (for example plain `net11.0` in a test project), `IsPlatformSupported` is `false` and the methods throw `NotImplementedException`.

## Platform setup

No runtime permission prompts are needed. Each platform needs only the setup below.

### Android

Add the biometric permission to `Platforms/Android/AndroidManifest.xml`:

```xml
<uses-permission android:name="android.permission.USE_BIOMETRIC" />
```

The plugin shows the prompt from `Platform.CurrentActivity`, which must be an `AndroidX.AppCompat.App.AppCompatActivity`. The default MAUI `MainActivity` (derived from `MauiAppCompatActivity`) already is.

### iOS and Mac Catalyst

Add a Face ID usage description to `Platforms/iOS/Info.plist` (and `Platforms/MacCatalyst/Info.plist`):

```xml
<key>NSFaceIDUsageDescription</key>
<string>Use Face ID to sign in.</string>
```

Without this key, Face ID authentication fails with an error that names the missing key.

### Windows

No setup. The user must have Windows Hello configured on the device.

## Register the service

In `MauiProgram.cs`:

```csharp
using Plugin.Maui.Biometric;

builder.Services.AddSingleton<IBiometric>(BiometricAuthenticationService.Default);
```

Without dependency injection, use `BiometricAuthenticationService.Default` directly.

## Authenticate

```csharp
using Plugin.Maui.Biometric;

public partial class LoginPage : ContentPage
{
    private readonly IBiometric _biometric;

    public LoginPage(IBiometric biometric)
    {
        InitializeComponent();
        _biometric = biometric;
    }

    private async void OnUnlockClicked(object sender, EventArgs e)
    {
        var status = await _biometric.GetAuthenticationStatusAsync();
        if (status != BiometricHwStatus.Success)
        {
            await DisplayAlertAsync("Biometrics unavailable", $"Status: {status}", "OK");
            return;
        }

        var request = new AuthenticationRequest
        {
            Title = "Sign in",                  // required on Android and iOS/macOS
            Subtitle = "Confirm it's you",      // Android only
            NegativeText = "Cancel",            // required on Android when AllowPasswordAuth is false
            Description = "Sign in to MyApp",   // the prompt message on Windows
            AllowPasswordAuth = false,
            AuthStrength = AuthenticatorStrength.Strong
        };

        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(1));
        var result = await _biometric.AuthenticateAsync(request, cts.Token);

        if (result.Status == BiometricResponseStatus.Success)
            await Shell.Current.GoToAsync("//home");
        else
            await DisplayAlertAsync("Not signed in", result.ErrorMsg, "OK");
    }
}
```

Call `AuthenticateAsync` from the UI thread, as an event handler like the one above does. From other code, dispatch to the UI thread first (for example `await Dispatcher.DispatchAsync(...)`).

If you set `AllowPasswordAuth = true`, the user can fall back to the device PIN, pattern, password or passcode. In that case, don't block on `GetAuthenticationStatusAsync()` returning `Success`, because the device credential may work even when biometrics are not enrolled.

## Next

- [API reference](api-reference.md): every type and member.
- [Platform behavior](platform-behavior.md): what each request property and status value means on each platform.
