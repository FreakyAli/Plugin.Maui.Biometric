using Java.Security;
using Javax.Crypto;
using Android.Security.Keystore;
using Android.Runtime;

namespace Plugin.Maui.Biometric;

internal class AndroidKeyStoreHelpers
{
    internal static readonly string KeyStoreName = "AndroidKeyStore";

    internal static KeyOperationResult TryCreateKeyWithSecurityLevel
                    (string keyId, string keyAlgorithm, KeyStorePurpose purpose,
                    CryptoKeyOptions options, bool preferStrongBox)
    {
        try
        {
            using var keyGen = KeyGenerator.GetInstance(keyAlgorithm, KeyStoreName);
            if (keyGen == null)
            {
                return KeyOperationResult.Failure($"Failed to create key generator for algorithm {keyAlgorithm}.");
            }

            var keyGenSpecBuilder = new KeyGenParameterSpec.Builder(keyId, purpose)
                .SetKeySize(options.KeySize);

            ApplyUserAuthentication(keyGenSpecBuilder, options);

            // Algorithm-specific configuration
            if (options.Algorithm == KeyAlgorithm.Aes)
            {
                keyGenSpecBuilder
                    .SetBlockModes(MapBlockMode(options.BlockMode))
                    .SetEncryptionPaddings(MapPadding(options.Padding));
            }
            else if (options.Algorithm == KeyAlgorithm.Rsa)
            {
                keyGenSpecBuilder
                    .SetEncryptionPaddings(MapPadding(options.Padding))
                    .SetDigests(MapDigest(options.Digest));
            }
            else if (options.Algorithm == KeyAlgorithm.Ec)
            {
                keyGenSpecBuilder.SetDigests(MapDigest(options.Digest));
            }

            // Try StrongBox if requested and supported (Android 9+)
            if (preferStrongBox && OperatingSystem.IsAndroidVersionAtLeast(28))
            {
                keyGenSpecBuilder.SetIsStrongBoxBacked(true);
            }

            var keyGenSpec = keyGenSpecBuilder.Build();
            keyGen.Init(keyGenSpec);

            var secretKey = keyGen.GenerateKey();

            // Determine actual security level achieved
            var securityLevelName = GetActualSecurityLevel(keyId, preferStrongBox);

            var securityMessage = preferStrongBox
                ? $"Key created with {securityLevelName} security (StrongBox {(securityLevelName == "StrongBox" ? "achieved" : "fell back")})"
                : $"Key created with {securityLevelName} security";

            return KeyOperationResult.Success(securityLevelName, securityMessage);
        }
        catch (ProviderException ex) when (ex.Message?.Contains("StrongBox") == true)
        {
            if (preferStrongBox)
            {
                // StrongBox failed, caller should retry without it
                return KeyOperationResult.Failure($"StrongBox unavailable: {ex.GetFullMessage()}");
            }
            return KeyOperationResult.Failure($"Key creation failed: {ex.GetFullMessage()}");
        }
        catch (InvalidAlgorithmParameterException ex)
        {
            return KeyOperationResult.Failure($"Invalid parameters for '{keyAlgorithm}': {ex.GetFullMessage()}");
        }
        catch (KeyStoreException ex)
        {
            return KeyOperationResult.Failure($"KeyStore error while checking key '{keyId}': {ex.GetFullMessage()}");
        }
        catch (Exception ex)
        {
            return KeyOperationResult.Failure($"Unexpected error: {ex.GetFullMessage()}");
        }
    }

    /// <summary>
    /// Creates an RSA or EC key pair using <see cref="KeyPairGenerator"/>.
    /// Mirrors <see cref="TryCreateKeyWithSecurityLevel"/> for symmetric keys.
    /// </summary>
    internal static KeyOperationResult TryCreateKeyPairWithSecurityLevel
                    (string keyId, string keyAlgorithm, KeyStorePurpose purpose,
                    CryptoKeyOptions options, bool preferStrongBox)
    {
        try
        {
            using var keyPairGen = KeyPairGenerator.GetInstance(keyAlgorithm, KeyStoreName);
            if (keyPairGen == null)
            {
                return KeyOperationResult.Failure($"Failed to create key pair generator for algorithm {keyAlgorithm}.");
            }

            var keyGenSpecBuilder = new KeyGenParameterSpec.Builder(keyId, purpose)
                .SetKeySize(options.KeySize);

            ApplyUserAuthentication(keyGenSpecBuilder, options);

            // Algorithm-specific configuration
            if (options.Algorithm == KeyAlgorithm.Rsa)
            {
                keyGenSpecBuilder
                    .SetEncryptionPaddings(MapPadding(options.Padding))
                    .SetSignaturePaddings(KeyProperties.SignaturePaddingRsaPkcs1)
                    .SetDigests(MapRsaDigests(options));
            }
            else if (options.Algorithm == KeyAlgorithm.Ec)
            {
                keyGenSpecBuilder.SetDigests(MapDigest(options.Digest));
            }

            // Try StrongBox if requested and supported (Android 9+)
            if (preferStrongBox && OperatingSystem.IsAndroidVersionAtLeast(28))
            {
                keyGenSpecBuilder.SetIsStrongBoxBacked(true);
            }

            var keyGenSpec = keyGenSpecBuilder.Build();
            keyPairGen.Initialize(keyGenSpec);

            var keyPair = keyPairGen.GenerateKeyPair();

            // Determine actual security level achieved
            var securityLevelName = GetActualSecurityLevel(keyId, preferStrongBox);

            var securityMessage = preferStrongBox
                ? $"Key pair created with {securityLevelName} security (StrongBox {(securityLevelName == "StrongBox" ? "achieved" : "fell back")})"
                : $"Key pair created with {securityLevelName} security";

            return KeyOperationResult.Success(securityLevelName, securityMessage);
        }
        catch (ProviderException ex) when (ex.Message?.Contains("StrongBox") == true)
        {
            if (preferStrongBox)
            {
                // StrongBox failed, caller should retry without it
                return KeyOperationResult.Failure($"StrongBox unavailable: {ex.GetFullMessage()}");
            }
            return KeyOperationResult.Failure($"Key pair creation failed: {ex.GetFullMessage()}");
        }
        catch (InvalidAlgorithmParameterException ex)
        {
            return KeyOperationResult.Failure($"Invalid parameters for '{keyAlgorithm}': {ex.GetFullMessage()}");
        }
        catch (KeyStoreException ex)
        {
            return KeyOperationResult.Failure($"KeyStore error while creating key pair '{keyId}': {ex.GetFullMessage()}");
        }
        catch (Exception ex)
        {
            return KeyOperationResult.Failure($"Unexpected error: {ex.GetFullMessage()}");
        }
    }

    /// <summary>
    /// Per-operation authentication.
    /// <para>Default: Class 3 biometric only. Android invalidates such keys when a new biometric is
    /// enrolled, which is the equivalent of Apple's <c>BiometryCurrentSet</c>.</para>
    /// <para>API 30+ with <see cref="CryptoKeyOptions.AllowDeviceCredentialUnlock"/>: Class 3 biometric
    /// <b>or</b> device credential. Such keys are not invalidated by new enrollments.</para>
    /// <para>API 26–29: always biometric-only, because a CryptoObject cannot be combined with
    /// DEVICE_CREDENTIAL before API 30; encrypt/decrypt rejects <c>AllowPasswordAuth</c> there.</para>
    /// </summary>
    private static void ApplyUserAuthentication(KeyGenParameterSpec.Builder builder, CryptoKeyOptions options)
    {
        builder.SetUserAuthenticationRequired(options.RequireUserAuthentication);
        if (!options.RequireUserAuthentication)
            return;

        if (OperatingSystem.IsAndroidVersionAtLeast(30))
        {
            var authTypes = options.AllowDeviceCredentialUnlock
                ? KeyPropertiesAuthType.BiometricStrong | KeyPropertiesAuthType.DeviceCredential
                : KeyPropertiesAuthType.BiometricStrong;
            builder.SetUserAuthenticationParameters(0, (int)authTypes);
        }
        else
        {
#pragma warning disable CA1422
            builder.SetUserAuthenticationValidityDurationSeconds(-1);
#pragma warning restore CA1422
        }
    }

    internal static string GetVersionBasedSecurityLevel(IKey? key, bool strongBoxAttempted)
    {
        // Disposed when this method returns, after all KeyInfo reads.
        using var keyInfo = GetKeyInfo(key);

        if (keyInfo is null)
            return "Unknown";

        if (OperatingSystem.IsAndroidVersionAtLeast(31))
        {
            return keyInfo.SecurityLevel switch
            {
                (int)KeyStoreSecurityLevel.Strongbox => "StrongBox",
                (int)KeyStoreSecurityLevel.TrustedEnvironment => "TEE",
                (int)KeyStoreSecurityLevel.Software => "Software",
                // KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE: in secure hardware, exact level not reported.
                -1 => "Hardware-backed (unknown secure)",
                // KeyProperties.SECURITY_LEVEL_UNKNOWN and anything newer: not provably hardware-backed.
                _ => "Unknown"
            };
        }
        else
        {
            var isHardwareBacked = keyInfo.IsInsideSecureHardware;
            if (strongBoxAttempted && isHardwareBacked)
                return "Hardware-backed (likely StrongBox)";
            else if (isHardwareBacked)
                return "Hardware-backed (TEE/StrongBox)";
            else
                return "Software";
        }
    }

    /// <summary>
    /// Whether the key can be unlocked with the device credential (API 30+). Returns <c>null</c>
    /// when this cannot be determined (older API level or unreadable key info).
    /// </summary>
    internal static bool? KeyAllowsDeviceCredential(IKey key)
    {
        if (!OperatingSystem.IsAndroidVersionAtLeast(30))
            return null;

        using var keyInfo = GetKeyInfo(key);
        if (keyInfo is null)
            return null;

        // A key that needs no authentication reports UserAuthenticationType 0 but accepts any prompt result.
        if (!keyInfo.IsUserAuthenticationRequired)
            return true;

        return (keyInfo.UserAuthenticationType & (int)KeyPropertiesAuthType.DeviceCredential) != 0;
    }

    private static KeyInfo? GetKeyInfo(IKey? key)
    {
        var keyInfoClass = Java.Lang.Class.FromType(typeof(KeyInfo));

        if (key is ISecretKey secretKey)
        {
            using var keyFactory = SecretKeyFactory.GetInstance(secretKey.Algorithm, KeyStoreName);
            return keyFactory?.GetKeySpec(secretKey, keyInfoClass)?.JavaCast<KeyInfo>();
        }

        if (key is IPrivateKey privateKey)
        {
            using var keyFactory = KeyFactory.GetInstance(privateKey.Algorithm, KeyStoreName);
            return keyFactory?.GetKeySpec(privateKey, keyInfoClass)?.JavaCast<KeyInfo>();
        }

        return null;
    }

    internal static string GetActualSecurityLevel(string keyId, bool strongBoxAttempted)
    {
        try
        {
            using var keyStore = KeyStore.GetInstance(KeyStoreName);
            keyStore?.Load(null);
            var key = keyStore?.GetKey(keyId, null);
            return GetVersionBasedSecurityLevel(key, strongBoxAttempted);
        }
        catch
        {
            return "Unknown";
        }
    }

    internal static string MapKeyAlgorithm(KeyAlgorithm algorithm)
    => algorithm switch
    {
        KeyAlgorithm.Aes => KeyProperties.KeyAlgorithmAes,
        KeyAlgorithm.Rsa => KeyProperties.KeyAlgorithmRsa,
        KeyAlgorithm.Ec => KeyProperties.KeyAlgorithmEc,
        _ => KeyProperties.KeyAlgorithmAes // Default to AES
    };

    internal static string MapTransformation(KeyAlgorithm algorithm, BlockMode blockMode, Padding padding)
    {
        // RSA has no block mode; JCA spells that "ECB" in RSA transformations.
        var mode = algorithm == KeyAlgorithm.Rsa ? KeyProperties.BlockModeEcb : MapBlockMode(blockMode);
        return $"{MapKeyAlgorithm(algorithm)}/{mode}/{MapPadding(padding)}";
    }

    /// <summary>
    /// Fails closed: only levels positively identified as secure hardware count.
    /// "Software" and "Unknown" (level could not be read) are both treated as not hardware-backed.
    /// </summary>
    internal static bool IsHardwareBacked(string? securityLevelName) =>
        securityLevelName is "StrongBox" or "TEE" ||
        securityLevelName?.StartsWith("Hardware-backed", StringComparison.Ordinal) == true;

    /// <summary>RSA OAEP encryption uses SHA-256, so the key must authorize it alongside the requested digest.</summary>
    private static string[] MapRsaDigests(CryptoKeyOptions options)
    {
        var digest = MapDigest(options.Digest);
        return options.Padding == Padding.Oaep && digest != KeyProperties.DigestSha256
            ? [digest, KeyProperties.DigestSha256]
            : [digest];
    }

    internal static KeyStorePurpose MapPurpose(CryptoOperation operation)
    {
        KeyStorePurpose purpose = 0;

        if (operation.HasFlag(CryptoOperation.Encrypt))
            purpose |= KeyStorePurpose.Encrypt;

        if (operation.HasFlag(CryptoOperation.Decrypt))
            purpose |= KeyStorePurpose.Decrypt;

        if (operation.HasFlag(CryptoOperation.Sign))
            purpose |= KeyStorePurpose.Sign;

        if (operation.HasFlag(CryptoOperation.Verify))
            purpose |= KeyStorePurpose.Verify;

        return purpose;
    }

    internal static string MapBlockMode(BlockMode blockMode) =>
        blockMode switch
        {
            BlockMode.Cbc => KeyProperties.BlockModeCbc,
            BlockMode.Gcm => KeyProperties.BlockModeGcm,
            BlockMode.Ctr => KeyProperties.BlockModeCtr,
            _ => KeyProperties.BlockModeGcm // Default
        };

    internal static string MapPadding(Padding padding) =>
        padding switch
        {
            Padding.None => KeyProperties.EncryptionPaddingNone,
            Padding.Pkcs7 => KeyProperties.EncryptionPaddingPkcs7,
            Padding.Pkcs1 => KeyProperties.EncryptionPaddingRsaPkcs1,
            Padding.Oaep => KeyProperties.EncryptionPaddingRsaOaep,
            _ => KeyProperties.EncryptionPaddingNone
        };

    internal static string MapDigest(Digest digest) =>
        digest switch
        {
            Digest.Sha1 => KeyProperties.DigestSha1,
            Digest.Sha224 => KeyProperties.DigestSha224,
            Digest.Sha256 => KeyProperties.DigestSha256,
            Digest.Sha384 => KeyProperties.DigestSha384,
            Digest.Sha512 => KeyProperties.DigestSha512,
            _ => KeyProperties.DigestSha256 // default
        };
}
