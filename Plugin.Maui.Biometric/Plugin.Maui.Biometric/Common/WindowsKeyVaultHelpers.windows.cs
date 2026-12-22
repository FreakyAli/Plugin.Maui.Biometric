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

    /// <summary>
    /// Serializes key creation and deletion in this process. It keeps two AES creates from both
    /// passing the existence check (PasswordVault.Add silently overwrites), and keeps the TPM
    /// rejected-key cleanup from deleting a key another call created in the meantime.
    /// A SemaphoreSlim, not a lock, because Windows Hello creation is async.
    /// </summary>
    private static readonly SemaphoreSlim KeyMutationLock = new(1, 1);

    // ─── Key Creation ─────────────────────────────────────────────────────────

    /// <summary>
    /// Generate a random AES key and store it as a PasswordVault credential.
    /// </summary>
    internal static async Task<KeyOperationResult> CreateSymmetricKeyAsync(string keyId, CryptoKeyOptions options)
    {
        // PasswordVault.Add silently overwrites an existing credential, which would destroy
        // the old key and make previously encrypted data unrecoverable.
        // WaitAsync, not Wait: a Windows Hello create can hold the lock across an await that
        // resumes on the UI thread, so blocking that thread here would deadlock.
        await KeyMutationLock.WaitAsync();
        try
        {
            // Only a confirmed "not found" lets creation proceed; any other vault error might
            // hide an existing key that Add would overwrite.
            var (exists, lookupError) = FindInVault(AesKeyPrefix + keyId);
            if (lookupError is not null)
                return KeyOperationResult.Failure($"Could not check whether key '{keyId}' exists: {lookupError}");
            if (exists)
                return KeyOperationResult.Failure($"Key '{keyId}' already exists.");

            // One key per ID across both stores, as on Android and Apple: DeleteKeyAsync removes
            // both, so a shared ID would let deleting one key silently destroy the other.
            if ((await KeyCredentialManager.OpenAsync(keyId)).Status == KeyCredentialStatus.Success)
                return KeyOperationResult.Failure($"Key '{keyId}' already exists as a Windows Hello key.");

            var keyBytes   = RandomNumberGenerator.GetBytes(options.KeySize / 8);
            var encodedKey = Convert.ToBase64String(keyBytes);

            var vault = new PasswordVault();
            vault.Add(new PasswordCredential(VaultResource, AesKeyPrefix + keyId, encodedKey));

            return KeyOperationResult.Success("PasswordVault", $"AES-{options.KeySize} key stored in PasswordVault.");
        }
        catch (Exception ex)
        {
            return KeyOperationResult.Failure($"Key creation error: {ex.GetFullMessage()}");
        }
        finally
        {
            KeyMutationLock.Release();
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

        // Held across the Windows Hello prompt and any TPM cleanup, so other creates/deletes wait.
        await KeyMutationLock.WaitAsync();
        try
        {
            // One key per ID across both stores (see CreateSymmetricKeyAsync).
            var (aesExists, lookupError) = FindInVault(AesKeyPrefix + keyId);
            if (lookupError is not null)
                return KeyOperationResult.Failure($"Could not check whether key '{keyId}' exists: {lookupError}");
            if (aesExists)
                return KeyOperationResult.Failure($"Key '{keyId}' already exists as an AES key.");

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
        finally
        {
            KeyMutationLock.Release();
        }
    }

    /// <summary>
    /// Only TPM-bound Windows Hello keys can be attested, so a successful attestation is the
    /// proof of hardware backing. Anything else (including an exception) deletes the new key and fails,
    /// so a retry does not hit "already exists" and an unconfirmed key is never left behind.
    /// <para><see cref="KeyCredentialAttestationStatus.TemporaryFailure"/> means the TPM's attestation
    /// certificate is not provisioned yet or could not be fetched (common on new or offline machines).
    /// It is reported as a retryable error, not as missing hardware.</para>
    /// </summary>
    private static async Task<KeyOperationResult> EnforceTpmBackingAsync(string keyId, KeyCredential credential)
    {
        string failure;
        try
        {
            var attestation = await credential.GetAttestationAsync();
            if (attestation.Status == KeyCredentialAttestationStatus.Success)
                return KeyOperationResult.Success("Windows Hello (TPM)", "Key created in Windows Hello (TPM-attested).");

            failure = attestation.Status == KeyCredentialAttestationStatus.TemporaryFailure
                ? "TPM attestation is temporarily unavailable (the attestation certificate may not be provisioned " +
                  "yet, or the device is offline). The key was not kept; retry key creation later."
                : $"Hardware-backed security is required but TPM attestation was not confirmed ({attestation.Status}).";
        }
        catch (Exception ex)
        {
            failure = $"Hardware-backed security is required but TPM attestation failed: {ex.GetFullMessage()}";
        }

        var (_, deleteError) = await TryDeleteWindowsHelloKeyAsync(keyId);
        var cleanup = deleteError is null ? string.Empty : $" Failed to delete the rejected key: {deleteError}";

        return KeyOperationResult.Failure(failure + cleanup);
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

        bool deletedAes, deletedWindowsHello;
        string? aesError, helloError;

        await KeyMutationLock.WaitAsync();
        try
        {
            (deletedAes, aesError) = TryDeleteFromVault(AesKeyPrefix + keyId);
            (deletedWindowsHello, helloError) = await TryDeleteWindowsHelloKeyAsync(keyId);
        }
        finally
        {
            KeyMutationLock.Release();
        }

        var deleted = deletedAes || deletedWindowsHello;

        // Report genuine errors (not just "not found"). If the key was removed from one store,
        // report success: the key is gone, and a failure would tell the caller it still exists.
        if (aesError is not null || helloError is not null)
        {
            var errors = string.Join("; ", new[] { aesError, helloError }.Where(e => e is not null));
            return deleted
                ? KeyOperationResult.Success(additionalInfo:
                    $"Key '{keyId}' deleted, but the other key store could not be checked: {errors}")
                : KeyOperationResult.Failure($"Delete encountered errors: {errors}");
        }

        return deleted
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
            var (aesExists, lookupError) = FindInVault(AesKeyPrefix + keyId);
            if (lookupError is not null)
                return KeyOperationResult.Failure($"Key existence check error: {lookupError}");
            if (aesExists)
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

    /// <summary>
    /// Looks up a vault credential. Only "element not found" counts as absent; any other
    /// vault error is returned so callers do not mistake it for a missing key.
    /// </summary>
    private static (bool exists, string? error) FindInVault(string credentialName)
    {
        try
        {
            new PasswordVault().Retrieve(VaultResource, credentialName);
            return (true, null);
        }
        catch (Exception ex) when (ex.HResult == unchecked((int)0x80070490)) // not found
        {
            return (false, null);
        }
        catch (Exception ex)
        {
            return (false, $"Vault lookup error: {ex.GetFullMessage()}");
        }
    }
}
