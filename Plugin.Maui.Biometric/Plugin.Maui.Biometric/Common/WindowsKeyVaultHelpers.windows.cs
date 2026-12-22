using System.Security.Cryptography;
using Windows.Security.Credentials;

namespace Plugin.Maui.Biometric;

/// <summary>
/// Static helper for Windows key management using PasswordVault and Windows Hello.
/// Mirrors <c>AppleKeychainHelpers</c> on iOS/macOS and <c>AndroidKeyStoreHelpers</c> on Android.
/// </summary>
internal static class WindowsKeyVaultHelpers
{
    // AES keys are stored as PasswordVault credentials under this resource name.
    // RSA/EC keys are stored as Windows Hello KeyCredentials keyed by keyId.
    internal const string VaultResource = "Plugin.Maui.Biometric";

    private const string AesKeyPrefix = "aes:";

    private static readonly object VaultCreateLock = new();

    // ─── Key Creation ─────────────────────────────────────────────────────────

    /// <summary>
    /// Generate a random AES key and store it as a PasswordVault credential.
    /// </summary>
    internal static KeyOperationResult CreateSymmetricKey(string keyId, CryptoKeyOptions options)
    {
        try
        {
            // PasswordVault.Add silently overwrites an existing credential, which would destroy
            // the old key and make previously encrypted data unrecoverable. The lock keeps two
            // concurrent creations from both passing the existence check.
            lock (VaultCreateLock)
            {
                if (TryFindInVault(AesKeyPrefix + keyId))
                    return KeyOperationResult.Failure($"Key '{keyId}' already exists.");

                var keyBytes   = RandomNumberGenerator.GetBytes(options.KeySize / 8);
                var encodedKey = Convert.ToBase64String(keyBytes);

                var vault = new PasswordVault();
                vault.Add(new PasswordCredential(VaultResource, AesKeyPrefix + keyId, encodedKey));
            }

            return KeyOperationResult.Success("PasswordVault", $"AES-{options.KeySize} key stored in PasswordVault.");
        }
        catch (Exception ex)
        {
            return KeyOperationResult.Failure($"Key creation error: {ex.GetFullMessage()}");
        }
    }

    /// <summary>
    /// Create a Windows Hello key pair via <see cref="KeyCredentialManager"/>.
    /// Windows Hello always creates an RSA-2048 key (TPM-backed where available), so other
    /// algorithms and sizes are rejected rather than silently substituted.
    /// </summary>
    internal static async Task<KeyOperationResult> CreateAsymmetricKeyAsync(string keyId, CryptoKeyOptions options)
    {
        if (options.Algorithm != KeyAlgorithm.Rsa || options.KeySize != 2048)
            return KeyOperationResult.Failure(
                $"Windows Hello only supports RSA-2048 keys; {options.Algorithm}-{options.KeySize} is not available on Windows.");

        try
        {
            var result = await KeyCredentialManager.RequestCreateAsync(
                keyId, KeyCredentialCreationOption.FailIfExists);

            if (result.Status == KeyCredentialStatus.Success && options.RequireHardwareBacking)
                return await EnforceTpmBackingAsync(keyId, result.Credential);

            return result.Status switch
            {
                KeyCredentialStatus.Success =>
                    KeyOperationResult.Success("Windows Hello", "Key created in Windows Hello."),
                KeyCredentialStatus.CredentialAlreadyExists =>
                    KeyOperationResult.Failure($"Key '{keyId}' already exists."),
                KeyCredentialStatus.UserCanceled =>
                    KeyOperationResult.Failure("Key creation was cancelled by user."),
                KeyCredentialStatus.NotFound =>
                    KeyOperationResult.Failure("Windows Hello is not set up on this device."),
                _ => KeyOperationResult.Failure($"Key creation failed: {result.Status}")
            };
        }
        catch (Exception ex)
        {
            return KeyOperationResult.Failure($"Key creation error: {ex.GetFullMessage()}");
        }
    }

    /// <summary>
    /// Only TPM-bound Windows Hello keys can be attested, so a successful attestation is the
    /// proof of hardware backing. Anything else deletes the new key and fails.
    /// </summary>
    private static async Task<KeyOperationResult> EnforceTpmBackingAsync(string keyId, KeyCredential credential)
    {
        var attestation = await credential.GetAttestationAsync();
        if (attestation.Status == KeyCredentialAttestationStatus.Success)
            return KeyOperationResult.Success("Windows Hello (TPM)", "Key created in Windows Hello (TPM-attested).");

        var (_, deleteError) = await TryDeleteWindowsHelloKeyAsync(keyId);
        var cleanup = deleteError is null ? string.Empty : $" Failed to delete the rejected key: {deleteError}";

        return KeyOperationResult.Failure(
            $"Hardware-backed security is required but TPM attestation was not confirmed ({attestation.Status}).{cleanup}");
    }

    // ─── Key Deletion ──────────────────────────────────────────────────────────

    /// <summary>
    /// Removes the key from PasswordVault (AES) and Windows Hello (RSA/EC).
    /// Mirrors how Android's KeyStore and Apple's Keychain handle all types under a single alias.
    /// </summary>
    internal static async Task<KeyOperationResult> DeleteKeyAsync(string keyId)
    {
        if (string.IsNullOrWhiteSpace(keyId))
            return KeyOperationResult.Failure("KeyId cannot be null or empty.");

        var (deletedAes, aesError) = TryDeleteFromVault(AesKeyPrefix + keyId);
        var (deletedWindowsHello, helloError) = await TryDeleteWindowsHelloKeyAsync(keyId);

        // Report genuine errors (not just "not found")
        if (aesError is not null || helloError is not null)
        {
            var errors = string.Join("; ", new[] { aesError, helloError }.Where(e => e is not null));
            return KeyOperationResult.Failure($"Delete encountered errors: {errors}");
        }

        return (deletedAes || deletedWindowsHello)
            ? KeyOperationResult.Success(additionalInfo: $"Key '{keyId}' successfully deleted.")
            : KeyOperationResult.Success(additionalInfo: $"Key '{keyId}' was already deleted or never existed.");
    }

    // ─── Key Existence ────────────────────────────────────────────────────────

    internal static async Task<KeyOperationResult> KeyExistsAsync(string keyId)
    {
        if (string.IsNullOrWhiteSpace(keyId))
            return KeyOperationResult.Failure("KeyId cannot be null or empty.");

        try
        {
            // Check AES (PasswordVault)
            if (TryFindInVault(AesKeyPrefix + keyId))
                return KeyOperationResult.Success(additionalInfo: $"Key '{keyId}' exists.");

            // Check RSA/EC (Windows Hello)
            var result = await KeyCredentialManager.OpenAsync(keyId);
            return result.Status == KeyCredentialStatus.Success
                ? KeyOperationResult.Success(additionalInfo: $"Key '{keyId}' exists.")
                : KeyOperationResult.Failure($"Key '{keyId}' does not exist.");
        }
        catch (Exception ex)
        {
            return KeyOperationResult.Failure($"Key existence check error: {ex.GetFullMessage()}");
        }
    }

    // ─── Key Retrieval ────────────────────────────────────────────────────────

    /// <summary>
    /// Retrieve AES key bytes from PasswordVault.
    /// The caller should gate this with <see cref="Windows.Security.Credentials.UI.UserConsentVerifier"/>
    /// before calling to enforce biometric protection.
    /// </summary>
    internal static (byte[]? keyBytes, string? error) RetrieveSymmetricKey(string keyId)
    {
        try
        {
            var vault      = new PasswordVault();
            var credential = vault.Retrieve(VaultResource, AesKeyPrefix + keyId);
            credential.RetrievePassword();

            return (Convert.FromBase64String(credential.Password), null);
        }
        catch (Exception ex)
        {
            return (null, $"Key retrieval error: {ex.GetFullMessage()}");
        }
    }

    /// <summary>
    /// Open the Windows Hello <see cref="KeyCredential"/> for the given key ID.
    /// Signing with the returned credential will trigger the Windows Hello biometric prompt.
    /// </summary>
    internal static async Task<(KeyCredential? credential, string? error)> OpenWindowsHelloKeyAsync(string keyId)
    {
        try
        {
            var result = await KeyCredentialManager.OpenAsync(keyId);
            return result.Status == KeyCredentialStatus.Success
                ? (result.Credential, null)
                : (null, $"Failed to open Windows Hello key: {result.Status}");
        }
        catch (Exception ex)
        {
            return (null, $"Key open error: {ex.GetFullMessage()}");
        }
    }

    // ─── Private Helpers ──────────────────────────────────────────────────────

    private static (bool deleted, string? error) TryDeleteFromVault(string credentialName)
    {
        try
        {
            var vault      = new PasswordVault();
            var credential = vault.Retrieve(VaultResource, credentialName);
            vault.Remove(credential);
            return (true, null);
        }
        catch (Exception ex) when (ex.HResult == unchecked((int)0x80070490)) // not found
        {
            return (false, null);
        }
        catch (Exception ex)
        {
            return (false, $"Vault delete error: {ex.GetFullMessage()}");
        }
    }

    private static async Task<(bool deleted, string? error)> TryDeleteWindowsHelloKeyAsync(string keyId)
    {
        try
        {
            await KeyCredentialManager.DeleteAsync(keyId);
            return (true, null);
        }
        catch (Exception ex) when (ex.HResult == unchecked((int)0x80070490)) // not found
        {
            return (false, null);
        }
        catch (Exception ex)
        {
            return (false, $"Windows Hello delete error: {ex.GetFullMessage()}");
        }
    }

    private static bool TryFindInVault(string credentialName)
    {
        try
        {
            new PasswordVault().Retrieve(VaultResource, credentialName);
            return true;
        }
        catch (Exception ex) when (ex.HResult == unchecked((int)0x80070490)) // not found
        {
            return false;
        }
        catch
        {
            return false; // Other vault errors treated as not-found for existence check
        }
    }
}
