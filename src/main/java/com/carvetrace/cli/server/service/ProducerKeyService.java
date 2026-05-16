/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import com.carvetrace.cli.reconcile.report.PemKeyLoader;
import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.protocol.crypto.KeyFingerprint;
import jakarta.annotation.PostConstruct;
import java.io.IOException;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.HexFormat;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * Loads the producer public key once at startup (from {@link
 * CarveTraceProperties#getPublicKeyPath()}) and exposes it + its SHA-256 fingerprint as Spring
 * beans so downstream services (chain status, verify) share a single instance.
 */
@Service
public class ProducerKeyService {

    private static final Logger LOG = LoggerFactory.getLogger(ProducerKeyService.class);
    private static final HexFormat HEX = HexFormat.of();

    private final CarveTraceProperties props;
    private PublicKey publicKey;
    private String fingerprintHex;

    public ProducerKeyService(CarveTraceProperties props) {
        this.props = props;
    }

    @PostConstruct
    void load() {
        String pemPath = props.getPublicKeyPath();
        if (pemPath == null || pemPath.isBlank()) {
            LOG.info("ProducerKeyService: --public-key not configured; fingerprint + verify SKIP");
            return;
        }
        try {
            this.publicKey = PemKeyLoader.loadPublic(Path.of(pemPath));
            this.fingerprintHex = HEX.formatHex(KeyFingerprint.fingerprint(this.publicKey));
            LOG.info(
                    "ProducerKeyService: loaded public key (fingerprint {}…)",
                    fingerprintHex.substring(0, Math.min(12, fingerprintHex.length())));
        } catch (IOException e) {
            LOG.warn(
                    "ProducerKeyService: failed to load public key from {}: {}",
                    pemPath,
                    e.getMessage());
        }
    }

    /** May return {@code null} if {@code --public-key} was not provided or the load failed. */
    public PublicKey publicKey() {
        return publicKey;
    }

    /** Hex SHA-256 of the public key. Empty string when no key loaded. */
    public String fingerprintHex() {
        return fingerprintHex == null ? "" : fingerprintHex;
    }

    public boolean isLoaded() {
        return publicKey != null;
    }
}
