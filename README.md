# Plugin.Maui.Biometric

A biometric plugin for .NET MAUI

<div>
   <a href="https://www.nuget.org/packages/Plugin.Maui.Biometric"><img src="https://img.shields.io/nuget/v/Plugin.Maui.Biometric?color=blue&logo=nuget"></a>
   <a href="https://www.nuget.org/packages/Plugin.Maui.Biometric"><img src="https://img.shields.io/nuget/dt/Plugin.Maui.Biometric.svg"></a>
<a href="https://app.fossa.com/projects/git%2Bgithub.com%2FFreakyAli%2FPlugin.Maui.Biometric?ref=badge_shield" alt="FOSSA Status"><img src="https://app.fossa.com/api/projects/git%2Bgithub.com%2FFreakyAli%2FPlugin.Maui.Biometric.svg?type=shield"/></a>
   <a href="./LICENSE"><img src="https://img.shields.io/github/license/freakyali/plugin.maui.biometric"></a>
   <a href="https://www.codefactor.io/repository/github/freakyali/plugin.maui.biometric"><img src="https://www.codefactor.io/repository/github/freakyali/plugin.maui.biometric/badge" alt="CodeFactor" /></a>   
</div>


## Platforms

| Support       | OS            |
| ------------- |:-------------:|
| iOS             | iOS 15.0 + |
| macOS    | macOS 14.0+ (Mac Catalyst 17.0)|
| Android    | API 26+ (Oreo) | 
| Windows    | v.10.0.17763.0 |


### Like what you saw? Want to keep this repo alive?
[![](https://miro.medium.com/max/600/0*wrBJU05A3BULKcWA.gif)](https://www.buymeacoffee.com/FreakyAli)

### Note

Community PR's for the other platforms are welcome but I will personally not be able to maintain the other platforms, due to shortage of time and unavailablity of devices for testing.

## Introduction:

Add the following permissions for Android and iOS/macOS:

`AndroidManifest.xml`

    <uses-permission android:name="android.permission.USE_BIOMETRIC" />

`Info.plist`

    <key>NSFaceIDUsageDescription</key>
    <string>Need your face to unlock! </string>

To use it as a service all you need to do is add this line to your `MauiProgram.cs`

```
builder.Services.AddSingleton((e) => BiometricAuthenticationService.Default);
```

No runtime permission requests are needed, and this is it, you're ready to use our plugin!!

## Documentation: 

- [Getting started](docs/getting-started.md): install, platform setup and a complete example
- [API reference](docs/api-reference.md)
- [Platform behavior](docs/platform-behavior.md): how each platform handles requests and status values
- [llms.txt](llms.txt): a summary for AI coding assistants

More in the [wiki](https://github.com/FreakyAli/Plugin.Maui.Biometric/wiki).

## Activity 

Fossa: 

[![FOSSA Status](https://app.fossa.com/api/projects/git%2Bgithub.com%2FFreakyAli%2FPlugin.Maui.Biometric.svg?type=large)](https://app.fossa.com/projects/git%2Bgithub.com%2FFreakyAli%2FPlugin.Maui.Biometric?ref=badge_large)

Sparkline: 

[![Sparkline](https://stars.medv.io/FreakyAli/Plugin.Maui.Biometric.svg)](https://stars.medv.io/FreakyAli/Plugin.Maui.Biometric)

RepoBeats:

![RepoBeats](https://repobeats.axiom.co/api/embed/e3f0038f99b974cafcd3c67b7d90e1d55c17a2c8.svg "Repobeats analytics image")
