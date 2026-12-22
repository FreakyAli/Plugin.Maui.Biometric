using Java.Security;
using Javax.Crypto;

namespace Plugin.Maui.Biometric;

internal partial class SecureBiometricService
{
    /// <summary>
    /// Serializes key creation and deletion in this process. Without it, two creates for the same
    /// alias can both pass the existence check (the KeyStore then silently replaces the first key),
    /// and a rejected-key cleanup can delete a key that another call created in the meantime.
    /// </summary>
    private static readonly object KeyMutationLock = new();

    public partial Task<KeyOperationResult> CreateKeyAsync(string keyId, CryptoKeyOptions options)
    {
        lock (KeyMutationLock)
            return CreateKeyLocked(keyId, options);
    }

    public partial Task<KeyOperationResult> DeleteKeyAsync(string keyId)
    {
        lock (KeyMutationLock)
            return DeleteKeyLocked(keyId);
    }

    private static Task<KeyOperationResult> CreateKeyLocked(string keyId, CryptoKeyOptions options)
    {
        var validationResult = KeyCreationHelpers.PerformKeyCreationValidation(keyId, options);
        if (!validationResult.WasSuccessful)
        {
            return Task.FromResult(validationResult);
        }

        try
        {
            using var keyStore = KeyStore.GetInstance(AndroidKeyStoreHelpers.KeyStoreName);
            if (keyStore == null)
            {
                return Task.FromResult(KeyOperationResult.Failure("Failed to access Android KeyStore."));
            }

            keyStore.Load(null);

            if (keyStore.ContainsAlias(keyId))
            {
                return Task.FromResult(KeyOperationResult.Failure($"Key with alias '{keyId}' already exists."));
            }

            // Android Sign/Verify are not yet implemented — reject keys created for those operations.
            if (options.Algorithm != KeyAlgorithm.Aes &&
                (options.Operation.HasFlag(CryptoOperation.Sign) || options.Operation.HasFlag(CryptoOperation.Verify)))
            {
                return Task.FromResult(KeyOperationResult.Failure(
                    $"{options.Algorithm} keys with Sign/Verify operations are not yet supported on Android. " +
                    "This feature will be added in a future release."));
            }

            // Route symmetric (AES) and asymmetric (RSA/EC) to the appropriate generator
            return options.Algorithm == KeyAlgorithm.Aes
                ? Task.FromResult(CreateSymmetricKey(keyId, options))
                : Task.FromResult(CreateAsymmetricKey(keyId, options));
        }
        catch (KeyStoreException ex)
        {
            return Task.FromResult(KeyOperationResult.Failure
            ($"KeyStore error while checking key '{keyId}': {ex.GetFullMessage()}"));
        }
        catch (IOException ex)
        {
            return Task.FromResult(KeyOperationResult.Failure
            ($"Storage I/O error: {ex.GetFullMessage()}"));
        }
        catch (NoSuchAlgorithmException ex)
        {
            return Task.FromResult(KeyOperationResult.Failure
            ($"Algorithm not supported: {ex.GetFullMessage()}"));
        }
        catch (Exception ex)
        {
            return Task.FromResult(KeyOperationResult.Failure
            ($"Unexpected error: {ex.GetFullMessage()}"));
        }
    }

    /// <summary>
    /// Creates a symmetric AES key using <see cref="KeyGenerator"/>.
    /// </summary>
    private static KeyOperationResult CreateSymmetricKey(string keyId, CryptoKeyOptions options)
    {
        var keyAlgorithm = AndroidKeyStoreHelpers.MapKeyAlgorithm(options.Algorithm);
        var purpose = AndroidKeyStoreHelpers.MapPurpose(options.Operation);

        // Try StrongBox first; if that fails, try without StrongBox (TEE/Software)
        var result = AndroidKeyStoreHelpers.TryCreateKeyWithSecurityLevel(keyId, keyAlgorithm, purpose, options, preferStrongBox: true);
        if (!result.WasSuccessful)
            result = AndroidKeyStoreHelpers.TryCreateKeyWithSecurityLevel(keyId, keyAlgorithm, purpose, options, preferStrongBox: false);

        return EnforceHardwareBacking(keyId, options, result);
    }

    /// <summary>
    /// When hardware backing is required but the created key is not provably hardware-backed,
    /// deletes the key and returns a failure. Leaving it would make a retry fail with
    /// "already exists" and let Encrypt/Decrypt silently use the rejected key.
    /// </summary>
    private static KeyOperationResult EnforceHardwareBacking(string keyId, CryptoKeyOptions options, KeyOperationResult result)
    {
        if (!result.WasSuccessful || !options.RequireHardwareBacking ||
            AndroidKeyStoreHelpers.IsHardwareBacked(result.SecurityLevelName))
            return result;

        string? cleanupError = null;
        try
        {
            using var keyStore = KeyStore.GetInstance(AndroidKeyStoreHelpers.KeyStoreName);
            keyStore?.Load(null);
            keyStore?.DeleteEntry(keyId);
        }
        catch (Exception ex)
        {
            cleanupError = $" Failed to delete the rejected key: {ex.GetFullMessage()}";
        }

        return KeyOperationResult.Failure(
            $"Hardware-backed security is required but the key's security level is '{result.SecurityLevelName}'.{cleanupError}");
    }

    /// <summary>
    /// Creates an asymmetric RSA or EC key pair using <see cref="KeyPairGenerator"/>.
    /// </summary>
    private static KeyOperationResult CreateAsymmetricKey(string keyId, CryptoKeyOptions options)
    {
        var keyAlgorithm = AndroidKeyStoreHelpers.MapKeyAlgorithm(options.Algorithm);
        var purpose = AndroidKeyStoreHelpers.MapPurpose(options.Operation);

        // Try StrongBox first; if that fails, try without StrongBox (TEE/Software)
        var result = AndroidKeyStoreHelpers.TryCreateKeyPairWithSecurityLevel(keyId, keyAlgorithm, purpose, options, preferStrongBox: true);
        if (!result.WasSuccessful)
            result = AndroidKeyStoreHelpers.TryCreateKeyPairWithSecurityLevel(keyId, keyAlgorithm, purpose, options, preferStrongBox: false);

        return EnforceHardwareBacking(keyId, options, result);
    }

    private static Task<KeyOperationResult> DeleteKeyLocked(string keyId)
    {
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return Task.FromResult(KeyOperationResult.Failure
            ($"KeyId cannot be null or empty."));
        }

        try
        {
            using var keyStore = KeyStore.GetInstance(AndroidKeyStoreHelpers.KeyStoreName);
            if (keyStore == null)
            {
                return Task.FromResult(KeyOperationResult.Failure
                ($"Failed to access Android KeyStore."));
            }

            keyStore.Load(null);

            if (!keyStore.ContainsAlias(keyId))
            {
                // Successful no-op - key already doesn't exist
                return Task.FromResult(KeyOperationResult.Success
                (additionalInfo: $"Key '{keyId}' was already deleted or never existed."));
            }

            keyStore.DeleteEntry(keyId);

            return Task.FromResult(KeyOperationResult.Success
            (additionalInfo: $"Key '{keyId}' successfully deleted."));
        }
        catch (KeyStoreException ex)
        {
            return Task.FromResult(KeyOperationResult.Failure
            ($"KeyStore error while checking key '{keyId}': {ex.GetFullMessage()}"));
        }
        catch (IOException ex)
        {
            return Task.FromResult(KeyOperationResult.Failure
            ($"Storage I/O error: {ex.GetFullMessage()}"));
        }
        catch (NoSuchAlgorithmException ex)
        {
            return Task.FromResult(KeyOperationResult.Failure
            ($"Algorithm not supported: {ex.GetFullMessage()}"));
        }
        catch (Exception ex)
        {
            return Task.FromResult(KeyOperationResult.Failure
            ($"Unexpected error: {ex.GetFullMessage()}"));
        }
    }

    public partial Task<KeyOperationResult> KeyExistsAsync(string keyId)
    {
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return Task.FromResult(KeyOperationResult.Failure
            ($"KeyId cannot be null or empty."));
        }

        try
        {
            using var keyStore = KeyStore.GetInstance(AndroidKeyStoreHelpers.KeyStoreName);
            if (keyStore == null)
            {
                return Task.FromResult(KeyOperationResult.Failure
                ($"Failed to access Android KeyStore."));
            }

            keyStore.Load(null);

            var exists = keyStore.ContainsAlias(keyId);
            if (exists)
            {
                return Task.FromResult(KeyOperationResult.Success
                (additionalInfo: $"Key '{keyId}' exists."));
            }
            else
            {
                return Task.FromResult(KeyOperationResult.Failure
                ($"Key '{keyId}' does not exist."));
            }
        }
        catch (KeyStoreException ex)
        {
            return Task.FromResult(KeyOperationResult.Failure
            ($"KeyStore error while checking key '{keyId}': {ex.GetFullMessage()}"));
        }
        catch (Java.IO.IOException ex)
        {
            return Task.FromResult(KeyOperationResult.Failure
            ($"Storage I/O error: {ex.GetFullMessage()}"));
        }
        catch (NoSuchAlgorithmException ex)
        {
            return Task.FromResult(KeyOperationResult.Failure
            ($"Algorithm not supported: {ex.GetFullMessage()}"));
        }
        catch (Exception ex)
        {
            return Task.FromResult(KeyOperationResult.Failure
            ($"Unexpected error: {ex.GetFullMessage()}"));
        }
    }

    public partial Task<SecureAuthenticationResponse> EncryptAsync(SecureAuthenticationRequest request, CancellationToken token)
        => BiometricPromptHelpers.ProcessCryptoAsync(request, CipherMode.EncryptMode, token);

    public partial Task<SecureAuthenticationResponse> DecryptAsync(SecureAuthenticationRequest request, CancellationToken token)
        => BiometricPromptHelpers.ProcessCryptoAsync(request, CipherMode.DecryptMode, token);

    /// <summary>
    /// Sign is not yet implemented on Android. Returns a failure response.
    /// </summary>
    public partial Task<SecureAuthenticationResponse> SignAsync(string keyId, byte[] inputData, KeyAlgorithm algorithm, Digest digest, CancellationToken token)
    {
        var validation = ValidateSignInput(keyId, inputData);
        if (validation is not null)
            return Task.FromResult(validation);

        return Task.FromResult(SecureAuthenticationResponse.Failure(
            "Signing is not yet supported on Android. This feature will be added in a future release."));
    }

    /// <summary>
    /// Verify is not yet implemented on Android. Returns a failure response.
    /// </summary>
    public partial Task<SecureAuthenticationResponse> VerifyAsync(string keyId, byte[] inputData, byte[] signature, KeyAlgorithm algorithm, Digest digest, CancellationToken token)
    {
        var validation = ValidateVerifyInput(keyId, inputData, signature);
        if (validation is not null)
            return Task.FromResult(validation);

        return Task.FromResult(SecureAuthenticationResponse.Failure(
            "Verification is not yet supported on Android. This feature will be added in a future release."));
    }
}
