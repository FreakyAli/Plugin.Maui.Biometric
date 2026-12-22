using Microsoft.Maui.ApplicationModel;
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
    /// Windows 11 (build 22000). On Windows 10, or if no active window handle can be obtained, the UWP
    /// call is used as a fallback.
    /// See: https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.ui.userconsentverifier
    /// </summary>
    internal static async Task<UserConsentVerificationResult> RequestVerificationAsync(string? message)
    {
        message ??= string.Empty;

        if (OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000))
        {
            var hwnd = await GetActiveWindowHandleAsync();
            if (hwnd != IntPtr.Zero)
                return await UserConsentVerifierInterop.RequestVerificationForWindowAsync(hwnd, message);
        }

        return await UserConsentVerifier.RequestVerificationAsync(message);
    }

    /// <summary>
    /// WinUI window objects are UI-thread-bound, so the lookup runs on the main thread even when
    /// authentication is requested from a background thread. Any failure returns
    /// <see cref="IntPtr.Zero"/> so the caller falls back to the UWP prompt instead of failing.
    /// </summary>
    private static async Task<IntPtr> GetActiveWindowHandleAsync()
    {
        static IntPtr Lookup()
        {
            var window = WindowStateManager.Default.GetActiveWindow();
            return window is null ? IntPtr.Zero : WinRT.Interop.WindowNative.GetWindowHandle(window);
        }

        try
        {
            return MainThread.IsMainThread ? Lookup() : await MainThread.InvokeOnMainThreadAsync(Lookup);
        }
        catch (Exception)
        {
            return IntPtr.Zero;
        }
    }
}
