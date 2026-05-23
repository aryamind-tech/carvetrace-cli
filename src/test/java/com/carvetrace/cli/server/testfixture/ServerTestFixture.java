/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.testfixture;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.List;

/**
 * Shared test fixture for the server-side test suite : creates a temp RocksDB producer context,
 * seeds it with envelope payloads, optionally writes a producer public-key PEM + private-key PEM so
 * the verify + report flows can be exercised end-to-end without any networking.
 */
public final class ServerTestFixture {

    private ServerTestFixture() {}

    /** Generate a fresh ECDSA P-256 key pair. */
    public static KeyPair newKeyPair() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        return g.generateKeyPair();
    }

    /** Write the public key as an X.509 SPKI PEM file ; returns the path. */
    public static Path writePublicKeyPem(Path dir, KeyPair kp) throws IOException {
        String b64 = Base64.getEncoder().encodeToString(kp.getPublic().getEncoded());
        StringBuilder sb = new StringBuilder("-----BEGIN PUBLIC KEY-----\n");
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(i + 64, b64.length())).append('\n');
        }
        sb.append("-----END PUBLIC KEY-----\n");
        Path target = dir.resolve("producer-public.pem");
        Files.writeString(target, sb.toString(), StandardCharsets.US_ASCII);
        return target;
    }

    /** Write the private key as a PKCS#8 PEM file ; returns the path. */
    public static Path writePrivateKeyPem(Path dir, KeyPair kp) throws IOException {
        String b64 = Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded());
        StringBuilder sb = new StringBuilder("-----BEGIN PRIVATE KEY-----\n");
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(i + 64, b64.length())).append('\n');
        }
        sb.append("-----END PRIVATE KEY-----\n");
        Path target = dir.resolve("producer-private.pem");
        Files.writeString(target, sb.toString(), StandardCharsets.US_ASCII);
        return target;
    }

    /**
     * Seed an envelope log under {@code dataDir} with each of the given JSON payloads. Producer id
     * = {@code "p"}, shard = 0, key pair = {@code kp}. Schema hash is left at the zero-filled
     * default — for tests that need a specific schema, see {@link #seedEventWithSchemaHash}.
     */
    public static void seedEvents(Path dataDir, KeyPair kp, String... payloads) throws IOException {
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, dataDir, kp)) {
            for (String p : payloads) {
                ctx.writeEvent(p.getBytes(StandardCharsets.UTF_8), new byte[32], List.of());
            }
        }
    }

    /**
     * Seed a single event with a caller-chosen {@code schemaHash}. Lets tests exercise the
     * schemaHash → decoder-label resolution path without depending on payload shape.
     */
    public static void seedEventWithSchemaHash(
            Path dataDir, KeyPair kp, byte[] schemaHash, byte[] payload) throws IOException {
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, dataDir, kp)) {
            ctx.writeEvent(payload, schemaHash, List.of());
        }
    }

    /** Convenience: build a {@link CarveTraceProperties} pointing at {@code dataDir}. */
    public static CarveTraceProperties props(
            Path dataDir, String publicKeyPath, String signingKeyPath) {
        CarveTraceProperties p = new CarveTraceProperties();
        p.setDataPath(dataDir.toAbsolutePath().toString());
        p.setProducerId("p");
        p.setShardId(0);
        p.setPublicKeyPath(publicKeyPath);
        p.setSigningKeyPath(signingKeyPath);
        return p;
    }
}
