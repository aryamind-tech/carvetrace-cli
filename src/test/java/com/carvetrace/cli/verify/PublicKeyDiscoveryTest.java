/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.verify;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class PublicKeyDiscoveryTest {

    @Test
    void finds_pem_in_same_directory_as_report(@TempDir Path tmp) throws Exception {
        Path report = tmp.resolve("report.pdf");
        Files.writeString(report, "%PDF-1.4");
        Path key = tmp.resolve("producer-pubkey.pem");
        Files.writeString(key, "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n");
        PublicKeyDiscovery.Result r = PublicKeyDiscovery.discover(report);
        assertTrue(r.found());
        assertEquals(key.toAbsolutePath(), r.path().toAbsolutePath());
    }

    @Test
    void finds_pem_in_sibling_keys_dir(@TempDir Path tmp) throws Exception {
        Path data = tmp.resolve("data");
        Files.createDirectories(data);
        Path report = data.resolve("report.pdf");
        Files.writeString(report, "%PDF-1.4");
        Path keysDir = tmp.resolve("keys");
        Files.createDirectories(keysDir);
        Path key = keysDir.resolve("producer-key.pem");
        Files.writeString(key, "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n");
        PublicKeyDiscovery.Result r = PublicKeyDiscovery.discover(report);
        assertTrue(r.found());
        assertEquals(key.toAbsolutePath(), r.path().toAbsolutePath());
    }

    @Test
    void returns_not_found_with_full_tried_list_when_nothing_present(@TempDir Path tmp)
            throws Exception {
        // Override user.home so the discovery's last-resort sample-app convention path
        // (~/carvetrace-sample/keys/producer-key.pem) doesn't accidentally match a key
        // left by a previous test or sample run on the same machine.
        String oldHome = System.getProperty("user.home");
        try {
            System.setProperty("user.home", tmp.toString());
            Path report = tmp.resolve("report.pdf");
            Files.writeString(report, "%PDF-1.4");
            PublicKeyDiscovery.Result r = PublicKeyDiscovery.discover(report);
            assertFalse(r.found(), "no convention path should resolve under a fresh tmp HOME");
            assertNull(r.path());
            assertFalse(
                    r.triedLocations().isEmpty(),
                    "tried list MUST be non-empty so the verifier can surface it as a clear error");
        } finally {
            if (oldHome != null) {
                System.setProperty("user.home", oldHome);
            }
        }
    }

    @Test
    void prefers_pubkey_pem_over_key_pem(@TempDir Path tmp) throws Exception {
        Path report = tmp.resolve("r.pdf");
        Files.writeString(report, "%PDF-1.4");
        Path pub = tmp.resolve("producer-pubkey.pem");
        Path priv = tmp.resolve("producer-key.pem");
        Files.writeString(pub, "PUB");
        Files.writeString(priv, "PRIV");
        PublicKeyDiscovery.Result r = PublicKeyDiscovery.discover(report);
        assertTrue(r.found());
        assertEquals(
                pub.toAbsolutePath(),
                r.path().toAbsolutePath(),
                "discovery MUST prefer the explicit -pubkey filename when both are present");
    }
}
