using Foundation;
using LocalAuthentication;
using Microsoft.Maui.ApplicationModel;

namespace Plugin.Maui.Biometric;

internal partial class BiometricService
{
    public partial Task<BiometricHwStatus> GetAuthenticationStatusAsync(AuthenticatorStrength authStrength)
    { 
        var (status, _) = LAContextHelpers.GetBiometricHwStatus();
        return Task.FromResult(status);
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

        if (!context.CanEvaluatePolicy(policy, out NSError? canEvaluateError))
        {
            response.Status = BiometricResponseStatus.Failure;
            response.ErrorMsg = canEvaluateError is null
                ? "Biometric authentication not available."
                : $"Biometric authentication not available. {LAContextHelpers.FormatError(canEvaluateError)}";
            return response;
        }

        // Without NSFaceIDUsageDescription the system auth UI (CoreAuthUI) is torn down and
        // EvaluatePolicy fails with the opaque "UI service connection invalidated" (-1000).
        if (context.BiometryType == LABiometryType.FaceId && !LAContextHelpers.HasFaceIdUsageDescription())
        {
            response.Status = BiometricResponseStatus.Failure;
            response.ErrorMsg = $"Face ID requires the '{LAContextHelpers.FaceIdUsageDescriptionKey}' key in your app's Info.plist.";
            return response;
        }

        try
        {
            // Register cancellation to invalidate the context
            using (token.Register(() => context.Invalidate()))
            {
                // The auth sheet is UI: start it from the main thread so it attaches to the active scene.
                var callback = await MainThread.InvokeOnMainThreadAsync(
                    () => context.EvaluatePolicyAsync(policy, LAContextHelpers.ReasonOrDefault(request.Title)));
                response.Status = callback.Item1
                    ? BiometricResponseStatus.Success
                    : BiometricResponseStatus.Failure;
                response.AuthenticationType = AuthenticationType.Unknown;
                response.ErrorMsg = callback.Item2 is null ? null : LAContextHelpers.FormatError(callback.Item2);
            }
        }
        catch (OperationCanceledException)
        {
            response.Status = BiometricResponseStatus.Failure;
            response.ErrorMsg = "Authentication was cancelled.";
        }

        return response;
    }

    public partial Task<BiometricType[]> GetEnrolledBiometricTypesAsync()
    {
        using var localAuthContext = new LAContext();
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
