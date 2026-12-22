namespace Plugin.Maui.Biometric;

public abstract class BaseAuthenticationRequest
{
    /// <summary>
    /// Offer the device credential (PIN, pattern, password or passcode) as an alternative to biometrics.
    /// <para><b>Secure encrypt/decrypt (<see cref="SecureAuthenticationRequest"/>):</b></para>
    /// <list type="bullet">
    ///   <item><b>Android 11+ (API 30+):</b> supported for keys created with
    ///     <see cref="CryptoKeyOptions.AllowDeviceCredentialUnlock"/>; the prompt offers Class 3 biometrics or the
    ///     device credential. For biometric-only keys (the default) the request fails before any prompt.</item>
    ///   <item><b>Android 8–10 (API 26–29):</b> not supported; the request fails, because Android cannot
    ///     combine a crypto operation with the device credential before API 30.</item>
    ///   <item><b>iOS/macOS:</b> not supported; the request fails, because keys are protected with
    ///     <c>BiometryCurrentSet</c> and cannot be unlocked with the passcode.</item>
    ///   <item><b>Windows:</b> ignored; Windows Hello decides which methods it offers.</item>
    /// </list>
    /// <para><b>Standard authentication on Android 9–10 (API 28–29):</b> fails when combined with
    /// <see cref="AuthenticatorStrength.Strong"/>, because Android does not support Class 3 biometrics plus the
    /// device credential there. Use <see cref="AuthenticatorStrength.Weak"/> to offer the device credential.</para>
    /// </summary>
    public bool AllowPasswordAuth { get; set; }

    /// <summary>
    /// Prompt title. <b>Android:</b> the prompt title, "Authenticate" when empty.
    /// <b>iOS/macOS:</b> the reason shown in the prompt, "Authenticate to continue" when empty.
    /// <para>The fallbacks are English only; set this for localized apps.</para>
    /// </summary>
    public string Title { get; set; } = string.Empty;

    /// <summary>Prompt subtitle (Android only).</summary>
    public string Subtitle { get; set; } = string.Empty;

    /// <summary>
    /// Negative (cancel) button text (Android only), shown when <see cref="AllowPasswordAuth"/> is <c>false</c>.
    /// "Cancel" when empty; the fallback is English only.
    /// </summary>
    public string NegativeText { get; set; } = string.Empty;

    /// <summary>
    /// On Windows Platform with Windows Hello, this property is used as a message for auth
    /// </summary>
    public string? Description { get; set; }

    /// <summary>
    /// Required biometric class on Android. Default: <see cref="AuthenticatorStrength.Strong"/> (Class 3).
    /// Secure encrypt/decrypt always requires Class 3. See <see cref="AllowPasswordAuth"/> for the
    /// Android 9–10 restriction on <c>Strong</c> with the device credential.
    /// </summary>
    public AuthenticatorStrength AuthStrength { get; set; }
}
