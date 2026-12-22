using BiometricPrompt = AndroidX.Biometric.BiometricPrompt;
using Platform = Microsoft.Maui.ApplicationModel.Platform;
using Microsoft.Maui.ApplicationModel;
using AndroidX.Core.Content;
using AndroidX.Biometric;
using Activity = AndroidX.AppCompat.App.AppCompatActivity;
using Android.Content.PM;
using Java.Util.Concurrent;

namespace Plugin.Maui.Biometric;

internal partial class BiometricService
{
    public partial Task<BiometricHwStatus> GetAuthenticationStatusAsync(AuthenticatorStrength authStrength)
    {
        if (Platform.CurrentActivity is not Activity activity)
        {
            return Task.FromResult(BiometricHwStatus.Failure);
        }

        var biometricManager = BiometricManager.From(activity);

        var strength = authStrength == AuthenticatorStrength.Strong
            ? BiometricManager.Authenticators.BiometricStrong
            : BiometricManager.Authenticators.BiometricWeak;

        int result = biometricManager.CanAuthenticate(strength);

        // Fallback: handle devices that incorrectly report "NoneEnrolled"
        if (result == BiometricManager.BiometricErrorNoneEnrolled)
        {
            var packageManager = activity.PackageManager;

            var hasFingerprint = packageManager?.HasSystemFeature(PackageManager.FeatureFingerprint) == true;
            var hasFace = OperatingSystem.IsAndroidVersionAtLeast(29) &&
                        packageManager?.HasSystemFeature(PackageManager.FeatureFace) == true;

            // If biometric hardware exists but CanAuthenticate failed to recognize enrollment, treat as partial success
            if (hasFingerprint || hasFace)
            {
                return Task.FromResult(BiometricHwStatus.PresentButNotEnrolled);
            }
        }

        var response = result switch
        {
            BiometricManager.BiometricSuccess => BiometricHwStatus.Success,
            BiometricManager.BiometricErrorNoHardware => BiometricHwStatus.NoHardware,
            BiometricManager.BiometricErrorHwUnavailable => BiometricHwStatus.Unavailable,
            BiometricManager.BiometricErrorNoneEnrolled => BiometricHwStatus.NotEnrolled,
            BiometricManager.BiometricErrorUnsupported => BiometricHwStatus.Unsupported,
            _ => BiometricHwStatus.Failure,
        };

        return Task.FromResult(response);
    }

    public partial async Task<AuthenticationResponse> AuthenticateAsync(AuthenticationRequest request, CancellationToken token)
    {
        // Fail rather than silently lowering Strong (Class 3) to Weak (Class 2).
        if (BiometricPromptHelpers.IsStrongWithCredentialUnsupported(request))
        {
            return new AuthenticationResponse
            {
                Status = BiometricResponseStatus.Failure,
                ErrorMsg = BiometricPromptHelpers.StrongWithCredentialUnsupportedMsg
            };
        }

        try
        {
            if (Platform.CurrentActivity is not Activity activity)
            {
                //This case should be logically unreachable but adding this just
                //In case for some reason Platform's CurrentActivity decides to flip with me.
                return new AuthenticationResponse
                {
                    Status = BiometricResponseStatus.Failure,
                    ErrorMsg = BiometricPromptHelpers.ActivityErrorMsg
                };
            }
            var activityExecutor = ContextCompat.GetMainExecutor(activity);
            if (activityExecutor is not IExecutor executor)
            {
                // Executor creation fails
                return new AuthenticationResponse
                {
                    Status = BiometricResponseStatus.Failure,
                    ErrorMsg = BiometricPromptHelpers.ExecutorErrorMsg
                };
            }

            var promptInfo = BiometricPromptHelpers.BuildPromptInfo(request);
            var authCallback = new AuthCallback()
            {
                Response = new TaskCompletionSource<AuthenticationResponse>()
            };

            // BiometricPrompt must be created and started on the main thread (runs inline if already there).
            var biometricPrompt = await MainThread.InvokeOnMainThreadAsync(() =>
            {
                var prompt = new BiometricPrompt(activity, executor, authCallback);
                prompt.Authenticate(promptInfo);
                return prompt;
            });

            using (token.Register(() => biometricPrompt.CancelAuthentication()))
            {
                var response = await authCallback.Response.Task.ConfigureAwait(false);
                return response;
            }
        }
        catch (Exception ex)
        {
            return new AuthenticationResponse
            {
                Status = BiometricResponseStatus.Failure,
                ErrorMsg = ex.Message + ex.StackTrace
            };
        }
    }

    public partial Task<BiometricType[]> GetEnrolledBiometricTypesAsync()
    {
        var biometricTypes = new List<BiometricType>();

        if (Platform.CurrentActivity is Activity activity)
        {
            var biometricManager = BiometricManager.From(activity);
            var canAuthenticate = biometricManager.CanAuthenticate(BiometricManager.Authenticators.BiometricWeak);

            if (canAuthenticate == BiometricManager.BiometricSuccess)
            {
                var packageManager = activity.PackageManager;

                // Face detection supported from Android 10 (API 29) onwards
                bool isFaceSupported = OperatingSystem.IsAndroidVersionAtLeast(29) &&
                                    packageManager?.HasSystemFeature(PackageManager.FeatureFace) == true;

                bool isFingerprintSupported = packageManager?.HasSystemFeature(PackageManager.FeatureFingerprint) == true;

                if (isFaceSupported)
                {
                    biometricTypes.Add(BiometricType.Face);
                }

                if (isFingerprintSupported)
                {
                    biometricTypes.Add(BiometricType.Fingerprint);
                }
            }
        }

        if (biometricTypes.Count == 0)
        {
            biometricTypes.Add(BiometricType.None);
        }

        return Task.FromResult(biometricTypes.ToArray());
    }

    private static partial bool GetIsPlatformSupported() => true;
}