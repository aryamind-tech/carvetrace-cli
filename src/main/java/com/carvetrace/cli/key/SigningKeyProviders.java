/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.key;

import com.carvetrace.sdk.key.Pkcs11SigningKeyProvider;
import com.carvetrace.sdk.key.SigningKeyProvider;
import com.carvetrace.sdk.pkcs11.Pkcs11Config;
import java.io.IOException;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

/**
 * Routes a signing-key location string to the right {@link SigningKeyProvider} implementation. Two
 * forms accepted :
 *
 * <ul>
 *   <li>{@code pem:/absolute/path/to/key.pem} — file-backed unencrypted PKCS#8 EC private key.
 *   <li>{@code pkcs11:lib=/usr/lib/softhsm/libsofthsm2.so;slot=0;alias=ct-signer[;label=hsm-name]}
 *       — PKCS#11 token (HSM, cloud HSM, SoftHSM2 in dev). The PIN MUST be supplied separately via
 *       {@link #fromUri(String, char[])} ; it is not embedded in the URI.
 *   <li>A bare path (no scheme) — interpreted as {@code pem:<path>} for back-compat with operators
 *       passing {@code --signing-key /path/to/key.pem} without a scheme.
 * </ul>
 *
 * <p>Sole entry point used by the wired callsites in cli — one place where the scheme dispatch
 * lives so future backends (e.g. {@code kms:}, {@code tpm:}) add one branch here rather than
 * touching the 9 signing callsites.
 */
public final class SigningKeyProviders {

    private SigningKeyProviders() {}

    /**
     * Resolve a signing-key URI to a {@link SigningKeyProvider}. PKCS#11 URIs are rejected — use
     * {@link #fromUri(String, char[])} to supply the token PIN.
     */
    public static SigningKeyProvider fromUri(String uri) throws IOException {
        return fromUri(uri, null);
    }

    /**
     * Resolve a signing-key URI to a {@link SigningKeyProvider}. The {@code pin} array is consumed
     * only by the PKCS#11 branch ; callers should still zeroise their copy after the call returns.
     */
    public static SigningKeyProvider fromUri(String uri, char[] pin) throws IOException {
        if (uri == null || uri.isBlank()) {
            throw new IllegalArgumentException("signing-key URI must not be blank");
        }
        String trimmed = uri.trim();
        if (trimmed.startsWith("pkcs11:")) {
            if (pin == null) {
                throw new IllegalArgumentException(
                        "PKCS#11 signing key requires a PIN ; pass it via the (uri, pin) overload");
            }
            return Pkcs11SigningKeyProvider.open(parsePkcs11Uri(trimmed), pin);
        }
        String pemPath = trimmed.startsWith("pem:") ? trimmed.substring("pem:".length()) : trimmed;
        return PemFileSigningKeyProvider.open(Path.of(pemPath));
    }

    /** Convenience for callers that already have a {@link Path} pointing at a PEM file. */
    public static SigningKeyProvider fromPemPath(Path pemFile) throws IOException {
        return PemFileSigningKeyProvider.open(pemFile);
    }

    /**
     * Parse {@code pkcs11:lib=...;slot=N;alias=...[;label=...]} into a {@link Pkcs11Config}.
     * Tolerates parameter order and skips empty segments.
     */
    static Pkcs11Config parsePkcs11Uri(String uri) {
        String body = uri.substring("pkcs11:".length());
        Map<String, String> params = new HashMap<>();
        for (String segment : body.split(";")) {
            if (segment.isBlank()) continue;
            int eq = segment.indexOf('=');
            if (eq <= 0) {
                throw new IllegalArgumentException(
                        "PKCS#11 URI segment must be 'key=value' : " + segment);
            }
            params.put(segment.substring(0, eq).trim(), segment.substring(eq + 1).trim());
        }
        String lib = params.get("lib");
        String slot = params.get("slot");
        String alias = params.get("alias");
        String label = params.get("label");
        if (lib == null || slot == null || alias == null) {
            throw new IllegalArgumentException(
                    "PKCS#11 URI requires lib= slot= alias= ; got " + params.keySet());
        }
        int slotId;
        try {
            slotId = Integer.parseInt(slot);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(
                    "PKCS#11 slot must be a non-negative integer : " + slot, e);
        }
        return new Pkcs11Config(Path.of(lib), slotId, alias, label);
    }
}
