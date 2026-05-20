/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.bundle;

import com.carvetrace.verify.report.AttestationSigner;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Objects;

/**
 * CARVETRACE.V04.BUNDLE_EXPORT Phase 4a — ECDSA-P256-SHA256 signature over the canonical bytes of a
 * bundle manifest.
 *
 * <p>Reuses the {@link AttestationSigner#SIG_ALG_ECDSA_P256_SHA256} algorithm identifier and JDK
 * {@code Signature.getInstance("SHA256withECDSA")} pattern already used for chain attestations. No
 * new crypto primitive, no new key — the producer's existing signing key signs both chain events
 * AND bundles.
 *
 * <p>The signed payload is the EXACT bytes of {@code manifest.json} as produced by {@link
 * BundleManifest#toCanonicalBytes()}. The verifier reads {@code manifest.json} bytes verbatim
 * (without re-canonicalization) and verifies the signature against those bytes — this keeps the
 * canonical form authoritative on the BundleBuilder side. See Q8 contract on {@link
 * BundleManifest}.
 */
public final class BundleSigner {

    private BundleSigner() {}

    /** Sign canonical manifest bytes. Returns the raw ECDSA signature. */
    public static byte[] sign(byte[] canonicalManifestBytes, PrivateKey producerPrivateKey)
            throws GeneralSecurityException {
        Objects.requireNonNull(canonicalManifestBytes, "canonicalManifestBytes");
        Objects.requireNonNull(producerPrivateKey, "producerPrivateKey");
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(producerPrivateKey);
        s.update(canonicalManifestBytes);
        return s.sign();
    }

    /**
     * Convenience : SHA-256 fingerprint of an X.509 public key (32 raw bytes). Matches the
     * convention used by {@link AttestationSigner#fingerprintOf}.
     */
    public static byte[] fingerprintOf(PublicKey publicKey) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(publicKey.getEncoded());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
