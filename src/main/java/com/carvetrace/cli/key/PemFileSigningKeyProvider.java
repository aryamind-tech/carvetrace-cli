/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.key;

import com.carvetrace.cli.crypto.PemKeyLoader;
import com.carvetrace.sdk.key.SigningKeyProvider;
import java.io.IOException;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Objects;

/**
 * {@link SigningKeyProvider} backed by an on-disk PEM-encoded PKCS#8 EC private key. Wraps the
 * existing {@link PemKeyLoader} — preserves its SEC-007 permission enforcement (refuses world-
 * readable PEMs, warns on group-readable). The matching public key is derived from the private
 * scalar via {@link PemKeyLoader#publicFromPrivate} (BouncyCastle EC math) so a single PEM file
 * containing only the private key suffices.
 *
 * <p>Lives in {@code carvetrace-cli} (not {@code carvetrace-sdk-java}) because the public-key
 * derivation needs BouncyCastle, which the slim sdk-java module deliberately doesn't pull in. The
 * provider interface itself lives in sdk-java so the wire contract is module-portable.
 */
public final class PemFileSigningKeyProvider implements SigningKeyProvider {

    private final PrivateKey privateKey;
    private final PublicKey publicKey;

    private PemFileSigningKeyProvider(PrivateKey privateKey, PublicKey publicKey) {
        this.privateKey = Objects.requireNonNull(privateKey, "privateKey");
        this.publicKey = Objects.requireNonNull(publicKey, "publicKey");
    }

    /**
     * Load a PEM file containing an unencrypted PKCS#8 EC private key. The matching public key is
     * derived from the private scalar — no separate {@code -----BEGIN PUBLIC KEY-----} block is
     * required.
     */
    public static PemFileSigningKeyProvider open(Path pemFile) throws IOException {
        Objects.requireNonNull(pemFile, "pemFile");
        PrivateKey priv = PemKeyLoader.loadPrivate(pemFile);
        PublicKey pub = PemKeyLoader.publicFromPrivate(priv);
        return new PemFileSigningKeyProvider(priv, pub);
    }

    @Override
    public PrivateKey privateKey() {
        return privateKey;
    }

    @Override
    public PublicKey publicKey() {
        return publicKey;
    }

    @Override
    public String backend() {
        return "pem";
    }

    @Override
    public boolean isHardwareBacked() {
        return false;
    }
}
