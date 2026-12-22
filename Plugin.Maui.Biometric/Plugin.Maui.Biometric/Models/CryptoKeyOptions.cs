namespace Plugin.Maui.Biometric;

/// <summary>
/// Configuration options for creating a hardware-backed cryptographic key.
/// <para>
/// <b>Platform-specific key size and algorithm constraints:</b>
/// <list type="bullet">
///   <item><b>Android StrongBox:</b> Only supports AES 128/256, RSA 2048, and EC P-256.
///     Larger keys (RSA 3072/4096, EC P-384/P-521) fall back to TEE or software.</item>
///   <item><b>Apple Secure Enclave:</b> Only supports EC P-256.
///     RSA and larger EC keys are stored in the Keychain (not Secure Enclave).</item>
///   <item><b>Windows:</b> Windows Hello keys are always RSA-2048 and support signing only
///     (not encrypt/decrypt). EC and other RSA sizes are rejected.</item>
/// </list>
/// </para>
/// </summary>
public sealed class CryptoKeyOptions
{
    /// <summary>
    /// Algorithm to be used for the key. Defaults to AES.
    /// <para><b>Android:</b> AES, RSA, and EC are supported.</para>
    /// <para><b>iOS/macOS:</b> AES (Keychain), EC P-256 (Secure Enclave), RSA (Keychain).</para>
    /// <para><b>Windows:</b> AES (PasswordVault), RSA-2048 (Windows Hello — signing only).</para>
    /// </summary>
    public KeyAlgorithm Algorithm { get; set; } = KeyAlgorithm.Aes;

    /// <summary>
    /// Intended operations for the key (Encrypt, Decrypt, Sign, Verify).
    /// <para><b>Note:</b> EC keys cannot be used for Encrypt/Decrypt — use Sign/Verify.
    /// AES keys cannot be used for Sign/Verify — use Encrypt/Decrypt.
    /// Windows RSA/EC keys only support Sign/Verify.</para>
    /// </summary>
    public CryptoOperation Operation { get; set; } = CryptoOperation.Encrypt | CryptoOperation.Decrypt;

    /// <summary>
    /// Key size in bits. Default: 256 (AES-256).
    /// <para>Valid sizes: AES: 128, 192, 256. RSA: 2048, 3072, 4096. EC: 256, 384, 521.</para>
    /// <para><b>Android StrongBox:</b> Limited to AES 128/256, RSA 2048, EC 256.</para>
    /// <para><b>Apple Secure Enclave:</b> Only EC 256 is Secure Enclave-backed.</para>
    /// </summary>
    public int KeySize { get; set; } = 256;

    /// <summary>
    /// Require biometric or device authentication for usage.
    /// When <c>true</c>, the key can only be used after the user authenticates.
    /// <para><b>Android:</b> the key accepts Class 3 biometrics only and is invalidated when a new
    /// biometric is enrolled, unless <see cref="AllowDeviceCredentialUnlock"/> is set.</para>
    /// <para><b>iOS/macOS:</b> the key accepts biometrics only (<c>BiometryCurrentSet</c>).</para>
    /// </summary>
    public bool RequireUserAuthentication { get; set; } = true;

    /// <summary>
    /// Opt-in: let the device credential (PIN/pattern/password) unlock the key as well as a Class 3 biometric.
    /// Default: <c>false</c> (biometric-only).
    /// <para><b>Security trade-off:</b> Android only invalidates a key on new biometric enrollment when the
    /// key is biometric-only. With this option, anyone who knows the device credential can enroll their own
    /// biometric (or use the credential directly) and the key stays usable.</para>
    /// <para><b>Android 11+ (API 30+):</b> the key accepts <c>BIOMETRIC_STRONG | DEVICE_CREDENTIAL</c>. Encrypt/decrypt
    /// requests that set <see cref="BaseAuthenticationRequest.AllowPasswordAuth"/> require a key created with this option.</para>
    /// <para><b>Android 8–10 (API 26–29):</b> ignored; keys are always biometric-only there.</para>
    /// <para><b>iOS/macOS, Windows:</b> ignored.</para>
    /// <para>Only applies when <see cref="RequireUserAuthentication"/> is <c>true</c>.</para>
    /// </summary>
    public bool AllowDeviceCredentialUnlock { get; set; }

    /// <summary>
    /// When <c>true</c>, key creation will fail if hardware-backed security (StrongBox, TEE,
    /// Secure Enclave, TPM) is not available. When <c>false</c> (default), the platform may
    /// fall back to software-backed storage (DPAPI on Windows, Keychain on Apple, Software keystore on Android).
    /// <para><b>Android:</b> Fails (and deletes the created key) unless the key is reported as StrongBox,
    /// TEE or hardware-backed. A security level that cannot be determined counts as not hardware-backed.</para>
    /// <para><b>iOS/macOS:</b> Only satisfiable by EC P-256 keys (Secure Enclave). AES, RSA and larger EC keys
    /// are always Keychain-backed, so requesting hardware backing for them fails. Without this option, an
    /// EC P-256 key the Secure Enclave rejects is stored in the Keychain instead.</para>
    /// <para><b>Windows:</b> AES keys always use PasswordVault (DPAPI, software). Setting this to <c>true</c>
    /// with AES on Windows will fail. RSA keys use Windows Hello and must pass TPM attestation. If attestation
    /// is temporarily unavailable (attestation certificate not yet provisioned, or offline), the key is deleted
    /// and creation fails with a retryable error.</para>
    /// </summary>
    public bool RequireHardwareBacking { get; set; }

    /// <summary>
    /// Block mode (CBC, GCM, etc). Default: GCM.
    /// <para>Only applicable to AES keys. RSA/EC keys should use <see cref="BlockMode.None"/>.</para>
    /// <para><b>Note:</b> GCM mode requires <see cref="Padding.None"/>.</para>
    /// </summary>
    public BlockMode BlockMode { get; set; } = BlockMode.Gcm;

    /// <summary>
    /// Padding scheme. Default: None (correct for AES-GCM).
    /// <para><b>Note:</b> GCM mode requires <see cref="Padding.None"/>.
    /// CBC mode requires a padding scheme (e.g., <see cref="Padding.Pkcs7"/>).</para>
    /// </summary>
   public Padding Padding { get; set; } = Padding.None;

    /// <summary>
    /// Digest algorithm (for signatures). Default: SHA256.
    /// Used when creating keys for Sign/Verify operations.
    /// </summary>
    public Digest Digest { get; set; } = Digest.Sha256;
}
