using Foundation;
using LocalAuthentication;
using Microsoft.Maui.ApplicationModel;

namespace Plugin.Maui.Biometric;

internal partial class BiometricService
{
    public partial Task<BiometricHwStatus> GetAuthenticationStatusAsync(AuthenticatorStrength authStrength)
    {
        var localAuthContext = new LAContext();
        if (localAuthContext.CanEvaluatePolicy(LAPolicy.DeviceOwnerAuthentication, out var _))
        {
            if (localAuthContext.CanEvaluatePolicy(LAPolicy.DeviceOwnerAuthenticationWithBiometrics, out var _))
            {
                if (localAuthContext.BiometryType != LABiometryType.None)
                {
                    return Task.FromResult(BiometricHwStatus.Success);
                }

                return Task.FromResult(BiometricHwStatus.NotEnrolled);
            }

            return Task.FromResult(BiometricHwStatus.Unavailable);
        }

        return Task.FromResult(BiometricHwStatus.Failure);
    }

    public async partial Task<AuthenticationResponse> AuthenticateAsync(AuthenticationRequest request, CancellationToken token)
    {
        var response = new AuthenticationResponse();
        using var context = new LAContext();

        if (request.AllowPasswordAuth is false)
        {
            context.LocalizedFallbackTitle = string.Empty;
        }

        LAPolicy policy = request.AllowPasswordAuth
            ? LAPolicy.DeviceOwnerAuthentication
            : LAPolicy.DeviceOwnerAuthenticationWithBiometrics;

        if (!context.CanEvaluatePolicy(policy, out NSError canEvaluateError))
        {
            response.Status = BiometricResponseStatus.Failure;
            response.ErrorMsg = canEvaluateError is null
                ? "Biometric authentication not available."
                : $"Biometric authentication not available. {FormatError(canEvaluateError)}";
            return response;
        }

        // Without NSFaceIDUsageDescription the system auth UI (CoreAuthUI) is torn down and
        // EvaluatePolicy fails with the opaque "UI service connection invalidated" (-1000).
        if (context.BiometryType == LABiometryType.FaceId && !HasFaceIdUsageDescription())
        {
            response.Status = BiometricResponseStatus.Failure;
            response.ErrorMsg = $"Face ID requires the '{FaceIdUsageDescriptionKey}' key in your app's Info.plist.";
            return response;
        }

        try
        {
            // Register cancellation to invalidate the context
            using (token.Register(() => context.Invalidate()))
            {
                // The auth sheet is UI: start it from the main thread so it attaches to the active scene.
                var callback = await MainThread.InvokeOnMainThreadAsync(
                    () => context.EvaluatePolicyAsync(policy, request.Title));
                response.Status = callback.Item1
                    ? BiometricResponseStatus.Success
                    : BiometricResponseStatus.Failure;
                response.AuthenticationType = AuthenticationType.Unknown;
                response.ErrorMsg = callback.Item2 is null ? null : FormatError(callback.Item2);
            }
        }
        catch (OperationCanceledException)
        {
            response.Status = BiometricResponseStatus.Failure;
            response.ErrorMsg = "Authentication was cancelled.";
        }

        return response;
    }

    private const string FaceIdUsageDescriptionKey = "NSFaceIDUsageDescription";

    // Error code LocalAuthentication returns when its UI service (CoreAuthUI) connection drops.
    private const nint UiServiceConnectionInvalidatedCode = -1000;

    private static bool HasFaceIdUsageDescription() =>
        NSBundle.MainBundle.ObjectForInfoDictionary(FaceIdUsageDescriptionKey) is NSString value
        && value.Length > 0;

    private static string FormatError(NSError error)
    {
        var message = $"{error.LocalizedDescription} ({error.Domain} {error.Code})";
        if (error.Code == UiServiceConnectionInvalidatedCode)
        {
            message += $" The system authentication UI could not be shown. Make sure '{FaceIdUsageDescriptionKey}' is set in Info.plist" +
                       " and the app is in the foreground. This can also happen on the iOS Simulator while a debugger is attached.";
        }
        return message;
    }


    public partial Task<BiometricType[]> GetEnrolledBiometricTypesAsync()
    {
        var localAuthContext = new LAContext();
        var biometricTypes = new List<BiometricType>();

        if (localAuthContext.CanEvaluatePolicy(LAPolicy.DeviceOwnerAuthenticationWithBiometrics, out _))
        {
            switch (localAuthContext.BiometryType)
            {
                case LABiometryType.FaceId:
                    biometricTypes.Add(BiometricType.Face);
                    break;
                case LABiometryType.TouchId:
                    biometricTypes.Add(BiometricType.Fingerprint);
                    break;
                case LABiometryType.None:
                default:
                    biometricTypes.Add(BiometricType.None);
                    break;
            }
        }
        return Task.FromResult(biometricTypes.ToArray());
    }

    private static partial bool GetIsPlatformSupported() => true;
}
