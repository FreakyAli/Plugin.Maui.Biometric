namespace Plugin.Maui.Biometric;

public abstract class BaseAuthenticationRequest
{
    /// <summary>
    /// Offer the device credential (PIN, pattern, password or passcode) as an alternative to biometrics.
    /// <para><b>Secure encrypt/decrypt (<see cref="SecureAuthenticationRequest"/>):</b></para>
    /// <list type="bullet">
    ///   <item><b>Android 11+ (API 30+):</b> supported; the prompt offers Class 3 biometrics or the device credential.</item>
    ///   <item><b>Android 8–10 (API 26–29):</b> not supported; the request fails, because Android cannot
    ///     combine a crypto operation with the device credential before API 30.</item>
    ///   <item><b>iOS/macOS:</b> not supported; the request fails, because keys are protected with
    ///     <c>BiometryCurrentSet</c> and cannot be unlocked with the passcode.</item>
    ///   <item><b>Windows:</b> ignored; Windows Hello decides which methods it offers.</item>
    /// </list>
    /// </summary>
    public bool AllowPasswordAuth { get; set; }
    public string Title { get; set; } = string.Empty;
    public string Subtitle { get; set; } = string.Empty;
    public string NegativeText { get; set; } = string.Empty;

    /// <summary>
    /// On Windows Platform with Windows Hello, this property is used as a message for auth
    /// </summary>
    public string? Description { get; set; }
    public AuthenticatorStrength AuthStrength { get; set; }
}
