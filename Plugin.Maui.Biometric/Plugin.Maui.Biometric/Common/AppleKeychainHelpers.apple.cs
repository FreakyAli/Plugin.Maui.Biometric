using Foundation;
using LocalAuthentication;
using Security;
using System.Security.Cryptography;

namespace Plugin.Maui.Biometric;

/// <summary>
/// Static helper for Apple Keychain and Secure Enclave key management.
/// Mirrors <c>AndroidKeyStoreHelpers</c> on Android.
/// </summary>
internal static class AppleKeychainHelpers
{
    // AES keys are stored as GenericPassword items under this service name.
    // RSA/EC keys are stored as SecKind.Key items with ApplicationTag = keyId.
    internal const string ServiceName = "Plugin.Maui.Biometric";

    // ─── Key Creation ────────────────────────────────────────────────────────

    /// <summary>
    /// Generate a random AES key and store it as a biometric-protected
    /// GenericPassword item in the Keychain.
    /// </summary>
    internal static KeyOperationResult CreateSymmetricKey(string keyId, CryptoKeyOptions options)
    {
        try
        {
            var keyBytes = RandomNumberGenerator.GetBytes(options.KeySize / 8);

            var sac = BuildAccessControl(options.RequireUserAuthentication);

            var record = new SecRecord(SecKind.GenericPassword)
            {
                Account = keyId,
                Service = ServiceName,
                Label = keyId,
                ValueData = NSData.FromArray(keyBytes),
                AccessControl = sac
            };

            return SecKeyChain.Add(record) switch
            {
                SecStatusCode.DuplicateItem => KeyOperationResult.Failure($"Key '{keyId}' already exists."),
                SecStatusCode.Success => KeyOperationResult.Success("Keychain", $"AES-{options.KeySize} key stored in Keychain."),
                var s => KeyOperationResult.Failure($"Failed to store key in Keychain: {s}")
            };
        }
        catch (Exception ex)
        {
            return KeyOperationResult.Failure($"Key creation error: {ex.GetFullMessage()}");
        }
    }

    /// <summary>
    /// Create an RSA or EC key pair.
    /// EC keys are placed in the Secure Enclave when available; RSA keys
    /// are placed in the Keychain with biometric access control.
    /// </summary>
    internal static KeyOperationResult CreateAsymmetricKey(string keyId, CryptoKeyOptions options)
    {
        try
        {
            // The Secure Enclave only supports EC P-256; P-384/P-521 stay in the Keychain.
            bool useSecureEnclave = IsSecureEnclaveEligible(options) && IsSecureEnclaveAvailable();

            // Secure Enclave requires the PrivateKeyUsage flag; Keychain keys follow the same
            // RequireUserAuthentication policy as AES keys.
            var sac = useSecureEnclave
                ? new SecAccessControl(SecAccessible.WhenPasscodeSetThisDeviceOnly,
                    SecAccessControlCreateFlags.PrivateKeyUsage | SecAccessControlCreateFlags.BiometryCurrentSet)
                : BuildAccessControl(options.RequireUserAuthentication);

            // Private key attributes: permanent storage, tagged by keyId, protected by SAC.
            var privateKeyAttrs = new SecKeyParameters
            {
                IsPermanent = true,
                ApplicationTag = NSData.FromString(keyId),
                AccessControl = sac
            };

            var keyParams = new SecKeyGenerationParameters
            {
                KeyType = MapKeyType(options.Algorithm),
                KeySizeInBits = options.KeySize,
                PrivateKeyAttrs = privateKeyAttrs
            };

            if (useSecureEnclave)
                keyParams.TokenID = SecTokenID.SecureEnclave;

            using var key = SecKey.CreateRandomKey(keyParams, out NSError? keyError);
            if (key is null)
                return KeyOperationResult.Failure($"Failed to create key: {keyError?.GetErrorMessage()}");

            var level = useSecureEnclave ? "Secure Enclave" : "Keychain";
            return KeyOperationResult.Success(level, $"Key created in {level}.");
        }
        catch (Exception ex)
        {
            return KeyOperationResult.Failure($"Key creation error: {ex.GetFullMessage()}");
        }
    }

    // ─── Key Deletion ─────────────────────────────────────────────────────────

    /// <summary>
    /// Removes the key from the Keychain.  Tries both GenericPassword (AES)
    /// and Key (RSA/EC) storage classes, mirroring how Android's KeyStore
    /// handles all types under a single alias.
    /// </summary>
    internal static KeyOperationResult DeleteKey(string keyId)
    {
        if (string.IsNullOrWhiteSpace(keyId))
            return KeyOperationResult.Failure("KeyId cannot be null or empty.");

        try
        {
            var passwordStatus = SecKeyChain.Remove(new SecRecord(SecKind.GenericPassword)
            {
                Account = keyId,
                Service = ServiceName
            });

            var keyStatus = SecKeyChain.Remove(new SecRecord(SecKind.Key)
            {
                ApplicationTag = NSData.FromString(keyId)
            });

            bool bothAcceptable =
                (passwordStatus is SecStatusCode.Success or SecStatusCode.ItemNotFound) &&
                (keyStatus is SecStatusCode.Success or SecStatusCode.ItemNotFound);

            bool actuallyDeleted = passwordStatus == SecStatusCode.Success
                                || keyStatus == SecStatusCode.Success;

            // If the key was removed from one location, report success: the key is gone, and a
            // failure would tell the caller it still exists.
            if (!bothAcceptable)
                return actuallyDeleted
                    ? KeyOperationResult.Success(additionalInfo:
                        $"Key '{keyId}' deleted, but the other Keychain location could not be checked (password={passwordStatus}, key={keyStatus}).")
                    : KeyOperationResult.Failure(
                        $"Failed to delete key (password={passwordStatus}, key={keyStatus}).");

            return actuallyDeleted
                ? KeyOperationResult.Success(additionalInfo: $"Key '{keyId}' successfully deleted.")
                : KeyOperationResult.Success(additionalInfo: $"Key '{keyId}' was already deleted or never existed.");
        }
        catch (Exception ex)
        {
            return KeyOperationResult.Failure($"Delete error: {ex.GetFullMessage()}");
        }
    }

    // ─── Key Existence ────────────────────────────────────────────────────────

    internal static KeyOperationResult KeyExists(string keyId)
    {
        if (string.IsNullOrWhiteSpace(keyId))
            return KeyOperationResult.Failure("KeyId cannot be null or empty.");

        try
        {
            return IsKeyPresent(keyId)
                ? KeyOperationResult.Success(additionalInfo: $"Key '{keyId}' exists.")
                : KeyOperationResult.Failure($"Key '{keyId}' does not exist.");
        }
        catch (Exception ex)
        {
            return KeyOperationResult.Failure($"Key existence check error: {ex.GetFullMessage()}");
        }
    }

    /// <summary>
    /// Returns <c>true</c> if an AES (GenericPassword) or RSA/EC (Key) item exists for
    /// <paramref name="keyId"/>, without showing any authentication UI.
    /// </summary>
    internal static bool IsKeyPresent(string keyId)
    {
        // QueryAsRecord requests the item data, which would trigger Face ID / Touch ID for
        // access-controlled items. A non-interactive context makes those return
        // InteractionNotAllowed / AuthFailed instead, which still proves the item exists.
        using var context = new LAContext { InteractionNotAllowed = true };

        SecKeyChain.QueryAsRecord(new SecRecord(SecKind.GenericPassword)
        {
            Account = keyId,
            Service = ServiceName,
            AuthenticationContext = context
        }, out SecStatusCode passwordStatus);

        if (passwordStatus is SecStatusCode.Success
                           or SecStatusCode.InteractionNotAllowed
                           or SecStatusCode.AuthFailed)
            return true;

        // Only a confirmed not-found counts as absence; any other status is a real error.
        if (passwordStatus != SecStatusCode.ItemNotFound)
            throw new InvalidOperationException($"Keychain query for AES key failed: {passwordStatus}");

        // RSA/EC (Key) — stored with ApplicationTag; returning a reference never prompts.
        using var key = SecKeyChain.QueryAsConcreteType(new SecRecord(SecKind.Key)
        {
            ApplicationTag = NSData.FromString(keyId)
        }, out SecStatusCode keyStatus) as IDisposable;

        return keyStatus switch
        {
            SecStatusCode.Success => true,
            SecStatusCode.ItemNotFound => false,
            _ => throw new InvalidOperationException($"Keychain query for RSA/EC key failed: {keyStatus}")
        };
    }

    // ─── Key Retrieval ────────────────────────────────────────────────────────

    /// <summary>
    /// Retrieve AES key bytes from the Keychain using an already-authenticated
    /// <see cref="LAContext"/> so no additional biometric prompt is shown.
    /// </summary>
    internal static (byte[]? keyBytes, string? error) RetrieveSymmetricKey(
        string keyId, LAContext authenticatedContext)
    {
        try
        {
            var record = new SecRecord(SecKind.GenericPassword)
            {
                Account = keyId,
                Service = ServiceName,
                AuthenticationContext = authenticatedContext
            };

            var result = SecKeyChain.QueryAsRecord(record, out SecStatusCode status);
            if (status != SecStatusCode.Success || result?.ValueData is null)
                return (null, $"Failed to retrieve AES key from Keychain: {status}");

            return (result.ValueData.ToArray(), null);
        }
        catch (Exception ex)
        {
            return (null, $"Key retrieval error: {ex.GetFullMessage()}");
        }
    }

    /// <summary>
    /// Retrieve the private half of an RSA/EC key using an already-authenticated
    /// <see cref="LAContext"/>.  Biometric UI will not be shown again.
    /// </summary>
    internal static (SecKey? privateKey, string? error) RetrieveAsymmetricPrivateKey(
        string keyId, LAContext authenticatedContext)
    {
        try
        {
            var record = new SecRecord(SecKind.Key)
            {
                ApplicationTag = NSData.FromString(keyId),
                KeyClass = SecKeyClass.Private,
                AuthenticationContext = authenticatedContext
            };

            var key = SecKeyChain.QueryAsConcreteType(record, out SecStatusCode status) as SecKey;
            if (status != SecStatusCode.Success || key is null)
                return (null, $"Failed to retrieve private key: {status}");

            return (key, null);
        }
        catch (Exception ex)
        {
            return (null, $"Private key retrieval error: {ex.GetFullMessage()}");
        }
    }

    /// <summary>
    /// Retrieve the public half of an RSA/EC key.  No biometric required.
    /// Only the private key is persisted, so the public key is derived from its reference
    /// (obtaining a reference does not require authentication; only using the private key does).
    /// </summary>
    internal static (SecKey? publicKey, string? error) RetrieveAsymmetricPublicKey(string keyId)
    {
        try
        {
            var record = new SecRecord(SecKind.Key)
            {
                ApplicationTag = NSData.FromString(keyId),
                KeyClass = SecKeyClass.Private
            };

            using var privateKey = SecKeyChain.QueryAsConcreteType(record, out SecStatusCode status) as SecKey;
            if (status != SecStatusCode.Success || privateKey is null)
                return (null, $"Failed to retrieve public key: {status}");

            var publicKey = privateKey.GetPublicKey();
            return publicKey is null
                ? (null, "Failed to derive public key from private key.")
                : (publicKey, null);
        }
        catch (Exception ex)
        {
            return (null, $"Public key retrieval error: {ex.GetFullMessage()}");
        }
    }

    // ─── Platform Checks ──────────────────────────────────────────────────────

    /// <summary>The Secure Enclave only supports EC P-256 keys.</summary>
    internal static bool IsSecureEnclaveEligible(CryptoKeyOptions options) =>
        options.Algorithm == KeyAlgorithm.Ec && options.KeySize == 256;

    /// <summary>
    /// Returns <c>true</c> when the device has a Secure Enclave and biometrics enrolled
    /// (A7+ / T1/T2 chip / Apple Silicon).
    /// </summary>
    internal static bool IsSecureEnclaveAvailable()
    {
        try
        {
            using var context = new LAContext();
            return context.CanEvaluatePolicy(LAPolicy.DeviceOwnerAuthenticationWithBiometrics, out _);
        }
        catch
        {
            return false;
        }
    }

    // ─── Access Control ───────────────────────────────────────────────────────

    private static SecAccessControl BuildAccessControl(bool requireBiometric)
    {
        var flags = requireBiometric
            ? SecAccessControlCreateFlags.BiometryCurrentSet
            : SecAccessControlCreateFlags.UserPresence;

        return new SecAccessControl(SecAccessible.WhenPasscodeSetThisDeviceOnly, flags);
    }

    // ─── Algorithm Mappings ───────────────────────────────────────────────────

    internal static SecKeyType MapKeyType(KeyAlgorithm algorithm) =>
        algorithm switch
        {
            KeyAlgorithm.Rsa => SecKeyType.RSA,
            KeyAlgorithm.Ec => SecKeyType.EC,
            _ => SecKeyType.EC
        };

    /// <summary>Maps the requested padding to the correct RSA encryption algorithm.</summary>
    internal static SecKeyAlgorithm MapEncryptAlgorithm(Padding padding) =>
        padding switch
        {
            Padding.Oaep => SecKeyAlgorithm.RsaEncryptionOaepSha256,
            Padding.Pkcs1 => SecKeyAlgorithm.RsaEncryptionPkcs1,
            _ => throw new ArgumentOutOfRangeException(nameof(padding), padding,
                "RSA encryption requires OAEP or PKCS1 padding.")
        };

    /// <summary>Maps algorithm + digest to the correct signing algorithm constant.</summary>
    internal static SecKeyAlgorithm MapSignatureAlgorithm(KeyAlgorithm algorithm, Digest digest) =>
        algorithm switch
        {
            KeyAlgorithm.Ec => digest switch
            {
                Digest.Sha1 => SecKeyAlgorithm.EcdsaSignatureMessageX962Sha1,
                Digest.Sha384 => SecKeyAlgorithm.EcdsaSignatureMessageX962Sha384,
                Digest.Sha512 => SecKeyAlgorithm.EcdsaSignatureMessageX962Sha512,
                _ => SecKeyAlgorithm.EcdsaSignatureMessageX962Sha256
            },
            KeyAlgorithm.Rsa => digest switch
            {
                Digest.Sha1 => SecKeyAlgorithm.RsaSignatureMessagePkcs1v15Sha1,
                Digest.Sha384 => SecKeyAlgorithm.RsaSignatureMessagePkcs1v15Sha384,
                Digest.Sha512 => SecKeyAlgorithm.RsaSignatureMessagePkcs1v15Sha512,
                _ => SecKeyAlgorithm.RsaSignatureMessagePkcs1v15Sha256
            },
            _ => SecKeyAlgorithm.EcdsaSignatureMessageX962Sha256
        };
}
