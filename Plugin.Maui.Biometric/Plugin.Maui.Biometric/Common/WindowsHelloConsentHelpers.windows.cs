using Microsoft.Maui.ApplicationModel;
using Windows.Foundation;
using Windows.Security.Credentials.UI;

namespace Plugin.Maui.Biometric;

/// <summary>
/// Shows the Windows Hello consent prompt. Shared by the standard and secure (crypto) flows.
/// </summary>
internal static class WindowsHelloConsentHelpers
{
    /// <summary>
    /// <see cref="UserConsentVerifier.RequestVerificationAsync"/> is a UWP API; desktop (WinUI) apps
    /// must bind the prompt to their window via <c>UserConsentVerifierInterop</c>, which requires
    /// Windows 11 (build 22000). On Windows 10, or if no active window is available, the UWP call
    /// is used as a fallback.
    /// See: https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.ui.userconsentverifier
    /// </summary>
    internal static IAsyncOperation<UserConsentVerificationResult> RequestVerificationAsync(string? message)
    {
        message ??= string.Empty;

        if (OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000))
        {
            var hwnd = GetActiveWindowHandle();
            if (hwnd != IntPtr.Zero)
                return UserConsentVerifierInterop.RequestVerificationForWindowAsync(hwnd, message);
        }

        return UserConsentVerifier.RequestVerificationAsync(message);
    }

    private static IntPtr GetActiveWindowHandle()
    {
        var window = WindowStateManager.Default.GetActiveWindow();
        return window is null ? IntPtr.Zero : WinRT.Interop.WindowNative.GetWindowHandle(window);
    }
}
