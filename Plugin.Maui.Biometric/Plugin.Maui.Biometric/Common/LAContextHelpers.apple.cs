using Foundation;
using LocalAuthentication;

namespace Plugin.Maui.Biometric;

internal static class LAContextHelpers
{
    internal const string FaceIdUsageDescriptionKey = "NSFaceIDUsageDescription";

    private const string DefaultLocalizedReason = "Authenticate to continue";

    /// <summary>
    /// <c>EvaluatePolicy</c> throws <c>NSInvalidArgumentException</c> for an empty reason, and the
    /// request's <c>Title</c> defaults to <see cref="string.Empty"/>.
    /// </summary>
    internal static string ReasonOrDefault(string? reason) =>
        string.IsNullOrWhiteSpace(reason) ? DefaultLocalizedReason : reason;

    // Error code LocalAuthentication returns when its UI service (CoreAuthUI) connection drops.
    private const nint UiServiceConnectionInvalidatedCode = -1000;

    internal static (BiometricHwStatus status, string? errorMessage) GetBiometricHwStatus()
    {
        using var localAuthContext = new LAContext();
        if (localAuthContext.CanEvaluatePolicy(LAPolicy.DeviceOwnerAuthentication, out var ownerError))
        {
            if (localAuthContext.CanEvaluatePolicy(LAPolicy.DeviceOwnerAuthenticationWithBiometrics, out var authError))
            {
                if (localAuthContext.BiometryType != LABiometryType.None)
                {
                    return (BiometricHwStatus.Success, null);
                }

                return (BiometricHwStatus.NotEnrolled, authError?.GetErrorMessage());
            }

            return (BiometricHwStatus.Unavailable, authError?.GetErrorMessage());
        }

        return (BiometricHwStatus.Failure, "Biometric authentication failed, " + ownerError?.GetErrorMessage());
    }

    internal static bool HasFaceIdUsageDescription() =>
        NSBundle.MainBundle.ObjectForInfoDictionary(FaceIdUsageDescriptionKey) is NSString value
        && value.Length > 0;

    internal static string FormatError(NSError error)
    {
        var message = $"{error.LocalizedDescription} ({error.Domain} {error.Code})";
        if (error.Code == UiServiceConnectionInvalidatedCode)
        {
            message += $" The system authentication UI could not be shown. Make sure '{FaceIdUsageDescriptionKey}' is set in Info.plist" +
                       " and the app is in the foreground. This can also happen on the iOS Simulator while a debugger is attached.";
        }
        return message;
    }
}
