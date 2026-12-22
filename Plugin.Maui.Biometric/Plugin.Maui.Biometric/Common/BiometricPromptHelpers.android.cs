using BiometricPrompt = AndroidX.Biometric.BiometricPrompt;
using Platform = Microsoft.Maui.ApplicationModel.Platform;
using Microsoft.Maui.ApplicationModel;
using Activity = AndroidX.AppCompat.App.AppCompatActivity;
using BiometricManager = AndroidX.Biometric.BiometricManager;
using Java.Util.Concurrent;
using AndroidX.Core.Content;
using Javax.Crypto;
using Javax.Crypto.Spec;
using Java.Security;
using Java.Security.Spec;

namespace Plugin.Maui.Biometric;

internal static class BiometricPromptHelpers
{
    internal const string ActivityErrorMsg = """
    Your Platform.CurrentActivity either returned null
    or is not of type `AndroidX.AppCompat.App.AppCompatActivity`,
    ensure your Activity is of the right type and that
    its not null when you call this method
    """;

    private const string DefaultPromptTitle = "Authenticate";
    private const string DefaultNegativeText = "Cancel";

    internal const string ExecutorErrorMsg = """
    Your Platform.CurrentActivity's main executor could not be obtained,
    ensure your Activity is of the right type and that
    its not null when you call this method
    """;

    private static SecureAuthenticationResponse? ValidateRequest(SecureAuthenticationRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.KeyId))
            return SecureAuthenticationResponse.Failure("Key ID cannot be null or empty");

        if (string.IsNullOrWhiteSpace(request.Transformation))
            return SecureAuthenticationResponse.Failure("Transformation cannot be null or empty");

        if (request.InputData == null || request.InputData.Length == 0)
            return SecureAuthenticationResponse.Failure("Input data cannot be null or empty");

        return null;
    }

    private static IKey GetKeyFromStore(string keyId)
    {
        using var keyStore = KeyStore.GetInstance(AndroidKeyStoreHelpers.KeyStoreName)
            ?? throw new InvalidOperationException("Failed to access Android KeyStore.");

        keyStore.Load(null);

        if (!keyStore.ContainsAlias(keyId))
            throw new InvalidOperationException($"Key with alias '{keyId}' does not exist.");

        return keyStore.GetKey(keyId, null)
            ?? throw new InvalidOperationException($"Key '{keyId}' could not be retrieved from KeyStore.");
    }

    private static Cipher InitCipher(SecureAuthenticationRequest request, CipherMode mode, IKey key)
    {
        var cipher = Cipher.GetInstance(request.Transformation)
            ?? throw new InvalidOperationException("Failed to create cipher.");

        var spec = GetParameterSpec(request, mode);
        if (spec is null)
            cipher.Init(mode, key);
        else
            cipher.Init(mode, key, spec);

        return cipher;
    }

    private static IAlgorithmParameterSpec? GetParameterSpec(SecureAuthenticationRequest request, CipherMode mode)
    {
        if (request.Algorithm == KeyAlgorithm.Rsa)
        {
            // OAEP with SHA-256, MGF1 with SHA-1: AndroidKeyStore only supports SHA-1 for MGF1
            // before API 34, and the same explicit spec must be used on both encrypt and decrypt.
            return request.Padding == Padding.Oaep
                ? new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.Sha1, PSource.PSpecified.Default)
                : null;
        }

        if (mode != CipherMode.DecryptMode)
            return null;

        // IV presence is validated by ProcessCryptoAsync before the cipher is created.
        // GCM requires GCMParameterSpec (with tag length); other modes use IvParameterSpec
        return request.BlockMode == BlockMode.Gcm
            ? new GCMParameterSpec(128, request.IV!) // 128-bit auth tag
            : new IvParameterSpec(request.IV!);
    }

    /// <summary>
    /// RSA encryption only needs the public key, which the Keystore does not gate behind
    /// user authentication, so no prompt is shown (mirrors the Apple implementation).
    /// </summary>
    private static SecureAuthenticationResponse EncryptWithPublicKey(SecureAuthenticationRequest request)
    {
        using var keyStore = KeyStore.GetInstance(AndroidKeyStoreHelpers.KeyStoreName)
            ?? throw new InvalidOperationException("Failed to access Android KeyStore.");

        keyStore.Load(null);

        using var certificate = keyStore.GetCertificate(request.KeyId)
            ?? throw new InvalidOperationException($"Key with alias '{request.KeyId}' does not exist.");

        // Copy the public key out of AndroidKeyStore so the default provider performs the
        // operation without the Keystore key's digest restrictions.
        var encoded = certificate.PublicKey?.GetEncoded()
            ?? throw new InvalidOperationException($"Key '{request.KeyId}' has no public key.");

        using var keyFactory = KeyFactory.GetInstance(Android.Security.Keystore.KeyProperties.KeyAlgorithmRsa)
            ?? throw new InvalidOperationException("Failed to create RSA key factory.");
        using var publicKey = keyFactory.GeneratePublic(new X509EncodedKeySpec(encoded))
            ?? throw new InvalidOperationException($"Failed to load public key for '{request.KeyId}'.");

        using var cipher = InitCipher(request, CipherMode.EncryptMode, publicKey);
        var cipherData = cipher.DoFinal(request.InputData);

        return cipherData is null || cipherData.Length == 0
            ? SecureAuthenticationResponse.Failure("RSA encryption produced no output.")
            : SecureAuthenticationResponse.Success(cipherData);
    }

    private static (Activity activity, IExecutor executor) GetActivityAndExecutor()
    {
        if (Platform.CurrentActivity is not Activity activity)
            throw new InvalidOperationException(BiometricPromptHelpers.ActivityErrorMsg);

        var activityExecutor = ContextCompat.GetMainExecutor(activity);
        if (activityExecutor is not IExecutor executor)
            throw new InvalidOperationException(BiometricPromptHelpers.ExecutorErrorMsg);

        return (activity, executor);
    }

    /// <summary>
    /// Builds a <see cref="BiometricPrompt.PromptInfo"/> from any <see cref="BaseAuthenticationRequest"/>.
    /// Shared between standard biometric auth and secure crypto auth flows.
    /// </summary>
    internal static BiometricPrompt.PromptInfo BuildPromptInfo(BaseAuthenticationRequest request,
        bool requireStrongBiometric = false)
    {
        var strength = requireStrongBiometric || request.AuthStrength == AuthenticatorStrength.Strong
            ? BiometricManager.Authenticators.BiometricStrong
            : BiometricManager.Authenticators.BiometricWeak;

        // AndroidX throws on Build() for an empty title, or an empty negative text when the
        // device credential is not offered; both default to string.Empty on the request.
        var builder = new BiometricPrompt.PromptInfo.Builder()
            .SetTitle(string.IsNullOrWhiteSpace(request.Title) ? DefaultPromptTitle : request.Title)
            .SetSubtitle(request.Subtitle)
            .SetDescription(request.Description);

        if (request.AllowPasswordAuth)
        {
            // Never downgrade the requested strength. Callers reject the one unsupported
            // combination (BiometricStrong | DeviceCredential on API 28-29) before getting here;
            // see IsStrongWithCredentialUnsupported.
            builder.SetAllowedAuthenticators(strength | BiometricManager.Authenticators.DeviceCredential);
        }
        else
        {
            builder.SetNegativeButtonText(
                string.IsNullOrWhiteSpace(request.NegativeText) ? DefaultNegativeText : request.NegativeText);
            builder.SetAllowedAuthenticators(strength);
        }

        return builder.Build();
    }

    /// <summary>
    /// AndroidX rejects <c>BIOMETRIC_STRONG | DEVICE_CREDENTIAL</c> on API 28-29 (it is supported
    /// below 28 and from 30). Requests that need Class 3 plus the device credential fail there.
    /// </summary>
    internal static bool IsStrongWithCredentialUnsupported(BaseAuthenticationRequest request) =>
        request.AllowPasswordAuth &&
        request.AuthStrength == AuthenticatorStrength.Strong &&
        OperatingSystem.IsAndroidVersionAtLeast(28) && !OperatingSystem.IsAndroidVersionAtLeast(30);

    internal const string StrongWithCredentialUnsupportedMsg =
        "AuthStrength.Strong with AllowPasswordAuth is not supported on Android 9-10 (API 28-29). " +
        "Use AuthStrength.Weak to allow the device credential there, or disable AllowPasswordAuth.";

    internal static async Task<SecureAuthenticationResponse> ProcessCryptoAsync(
    SecureAuthenticationRequest request, CipherMode mode,
    CancellationToken token)
    {
        var validationResult = ValidateCryptoRequest(request, mode);
        if (validationResult != null)
            return validationResult;

        // RSA encrypt below returns without a prompt, so it would otherwise ignore cancellation.
        if (token.IsCancellationRequested)
            return SecureAuthenticationResponse.Failure("Operation was cancelled.");

        try
        {
            if (request.Algorithm == KeyAlgorithm.Rsa && mode == CipherMode.EncryptMode)
                return EncryptWithPublicKey(request);

            using var key = GetKeyFromStore(request.KeyId);

            // Keys are biometric-only unless created with AllowDeviceCredentialUnlock. Offering the
            // PIN for such a key would only fail after the user entered it.
            if (request.AllowPasswordAuth && AndroidKeyStoreHelpers.KeyAllowsDeviceCredential(key) == false)
                return SecureAuthenticationResponse.Failure(
                    $"AllowPasswordAuth requires key '{request.KeyId}' to be created with " +
                    $"{nameof(CryptoKeyOptions)}.{nameof(CryptoKeyOptions.AllowDeviceCredentialUnlock)} = true.");

            using var cipher = InitCipher(request, mode, key);

            // BiometricPrompt registers lifecycle observers and commits fragment transactions,
            // so it must be created and started on the main thread (runs inline if already there).
            return await MainThread.InvokeOnMainThreadAsync(
                () => AuthenticateWithCipherAsync(request, cipher, token));
        }
        catch (UnrecoverableKeyException)
        {
            return SecureAuthenticationResponse.Failure("Key requires authentication but is not accessible");
        }
        catch (InvalidAlgorithmParameterException ex)
        {
            return SecureAuthenticationResponse.Failure($"Invalid algorithm parameters: {ex.Message}");
        }
        catch (InvalidKeyException ex)
        {
            return SecureAuthenticationResponse.Failure(
                $"Key '{request.KeyId}' is invalid for transformation '{request.Transformation}': {ex.Message}");
        }
        catch (Exception ex)
        {
            return SecureAuthenticationResponse.Failure($"{mode} failed: {ex.Message}");
        }
    }

    private static SecureAuthenticationResponse? ValidateCryptoRequest(SecureAuthenticationRequest request, CipherMode mode)
    {
        var validationResult = ValidateRequest(request);
        if (validationResult != null)
            return validationResult;

        // A CryptoObject cannot be combined with DeviceCredential before API 30, and keys created
        // there are biometric-only. On API 30+ the prompt offers BiometricStrong | DeviceCredential,
        // which the key accepts only if it was created with AllowDeviceCredentialUnlock.
        if (request.AllowPasswordAuth && !OperatingSystem.IsAndroidVersionAtLeast(30))
            return SecureAuthenticationResponse.Failure(
                "AllowPasswordAuth for encrypt/decrypt requires Android 11 (API 30) or later; " +
                "on older versions keys can only be unlocked with biometrics.");

        var isRsa = request.Algorithm == KeyAlgorithm.Rsa;
        if (isRsa && request.Padding is not (Padding.Oaep or Padding.Pkcs1))
            return SecureAuthenticationResponse.Failure("RSA encryption requires OAEP or PKCS1 padding.");

        // Reject null/empty IV for symmetric decrypt before touching the keystore
        if (!isRsa && mode == CipherMode.DecryptMode && (request.IV is null || request.IV.Length == 0))
            return SecureAuthenticationResponse.Failure("IV is required for decryption.");

        return null;
    }

    private static async Task<SecureAuthenticationResponse> AuthenticateWithCipherAsync(
        SecureAuthenticationRequest request, Cipher cipher, CancellationToken token)
    {
        var (activity, executor) = GetActivityAndExecutor();
        // Crypto-based auth requires Class 3 biometrics; AndroidX rejects a CryptoObject with BIOMETRIC_WEAK.
        var promptInfo = BuildPromptInfo(request, requireStrongBiometric: true);
        var authCallback = new SecureAuthCallback
        {
            Request = request,
            Response = new TaskCompletionSource<SecureAuthenticationResponse>()
        };

        using var biometricPrompt = new BiometricPrompt(activity, executor, authCallback);
        using var cryptoObject = new BiometricPrompt.CryptoObject(cipher);

        // The gate orders cancellation against prompt start: if cancellation wins (including
        // a token already cancelled, whose callback runs synchronously inside Register), the
        // prompt never starts; if the prompt started first, the callback dismisses it.
        var gate = new object();
        var cancelled = false;
        var started = false;

        using (token.Register(() =>
        {
            lock (gate)
            {
                cancelled = true;
                if (started)
                    biometricPrompt.CancelAuthentication();
            }
            authCallback.Response.TrySetResult(
                SecureAuthenticationResponse.Failure("Operation was cancelled."));
        }))
        {
            lock (gate)
            {
                if (!cancelled)
                {
                    biometricPrompt.Authenticate(promptInfo, cryptoObject);
                    started = true;
                }
            }
            return await authCallback.Response.Task;
        }
    }
}
