/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import com.carvetrace.cli.key.SigningKeyProviders;
import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.protocol.crypto.KeyFingerprint;
import com.carvetrace.sdk.key.SigningKeyProvider;
import jakarta.annotation.PostConstruct;
import java.io.IOException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.HexFormat;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * Loads the producer signing (private) key from {@code --signing-key} once at startup ;
 * reconstructs the matching public key so the report-signing path can fill the attestation's {@code
 * producer_key_fingerprint} slot with the SHA-256 hash the verifier will recompute.
 *
 * <p>If {@code --signing-key} is not configured, all accessors return null + {@link #isLoaded()}
 * returns false ; the reports endpoint downgrades to an "unsigned report" verdict and surfaces a
 * warning rather than failing outright.
 */
@Service
public class ProducerSigningKeyService {

    private static final Logger LOG = LoggerFactory.getLogger(ProducerSigningKeyService.class);
    private static final HexFormat HEX = HexFormat.of();

    private final CarveTraceProperties props;
    private PrivateKey privateKey;
    private PublicKey publicKey;
    private byte[] fingerprint;
    private String fingerprintHex;

    public ProducerSigningKeyService(CarveTraceProperties props) {
        this.props = props;
    }

    @PostConstruct
    void load() {
        String signingKeyUri = props.getSigningKeyPath();
        if (signingKeyUri == null || signingKeyUri.isBlank()) {
            LOG.info(
                    "ProducerSigningKeyService: --signing-key not configured ; "
                            + "reports endpoint will emit unsigned reports.");
            return;
        }
        try {
            // Routed via SigningKeyProviders so the property accepts both bare paths
            // (back-compat, treated as pem:) and pkcs11:lib=...;slot=N;alias=... URIs.
            // The provider holds the JCA session for the JVM lifetime ; PEM impl has a
            // no-op close, PKCS#11 impl releases the session at JVM shutdown.
            SigningKeyProvider provider = SigningKeyProviders.fromUri(signingKeyUri);
            this.privateKey = provider.privateKey();
            this.publicKey = provider.publicKey();
            this.fingerprint = KeyFingerprint.fingerprint(this.publicKey);
            this.fingerprintHex = HEX.formatHex(this.fingerprint);
            LOG.info(
                    "ProducerSigningKeyService: loaded signing key via {} backend"
                            + " (fingerprint {}…)",
                    provider.backend(),
                    fingerprintHex.substring(0, Math.min(12, fingerprintHex.length())));
        } catch (IOException e) {
            LOG.warn(
                    "ProducerSigningKeyService: failed to load signing key from {}: {}",
                    signingKeyUri,
                    e.getMessage());
        }
    }

    public PrivateKey privateKey() {
        return privateKey;
    }

    public PublicKey publicKey() {
        return publicKey;
    }

    public byte[] fingerprint() {
        return fingerprint;
    }

    public String fingerprintHex() {
        return fingerprintHex == null ? "" : fingerprintHex;
    }

    public boolean isLoaded() {
        return privateKey != null;
    }
}
