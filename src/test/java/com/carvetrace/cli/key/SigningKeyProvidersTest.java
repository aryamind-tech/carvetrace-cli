/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.key;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.carvetrace.sdk.key.SigningKeyProvider;
import com.carvetrace.sdk.pkcs11.Pkcs11Config;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SigningKeyProvidersTest {

    @Test
    void pem_uri_resolves_to_pem_provider(@TempDir Path tmp) throws Exception {
        Path key = writeTestPem(tmp);
        try (SigningKeyProvider provider = SigningKeyProviders.fromUri("pem:" + key)) {
            assertEquals("pem", provider.backend());
            assertFalse(provider.isHardwareBacked());
            assertNotNull(provider.privateKey());
            assertNotNull(provider.publicKey());
        }
    }

    @Test
    void bare_path_resolves_to_pem_provider(@TempDir Path tmp) throws Exception {
        Path key = writeTestPem(tmp);
        try (SigningKeyProvider provider = SigningKeyProviders.fromUri(key.toString())) {
            assertEquals("pem", provider.backend());
        }
    }

    @Test
    void from_pem_path_convenience(@TempDir Path tmp) throws Exception {
        Path key = writeTestPem(tmp);
        try (SigningKeyProvider provider = SigningKeyProviders.fromPemPath(key)) {
            assertEquals("pem", provider.backend());
            assertNotNull(provider.privateKey());
        }
    }

    @Test
    void pkcs11_uri_without_pin_throws() {
        assertThrows(
                IllegalArgumentException.class,
                () -> SigningKeyProviders.fromUri("pkcs11:lib=/tmp/x.so;slot=0;alias=ct-signer"));
    }

    @Test
    void blank_uri_throws() {
        assertThrows(IllegalArgumentException.class, () -> SigningKeyProviders.fromUri(""));
        assertThrows(IllegalArgumentException.class, () -> SigningKeyProviders.fromUri(null));
    }

    @Test
    void pkcs11_uri_parses_all_params() {
        Pkcs11Config c =
                SigningKeyProviders.parsePkcs11Uri(
                        "pkcs11:lib=/usr/lib/softhsm/libsofthsm2.so;slot=0;alias=ct-signer;label=hsm-prod");
        assertEquals(Path.of("/usr/lib/softhsm/libsofthsm2.so"), c.libraryPath());
        assertEquals(0, c.slotId());
        assertEquals("ct-signer", c.keyAlias());
        assertEquals("hsm-prod", c.tokenLabel());
    }

    @Test
    void pkcs11_uri_tolerates_param_order_and_optional_label() {
        Pkcs11Config c =
                SigningKeyProviders.parsePkcs11Uri("pkcs11:alias=x;slot=42;lib=/path/lib.so");
        assertEquals("x", c.keyAlias());
        assertEquals(42, c.slotId());
        assertEquals(Path.of("/path/lib.so"), c.libraryPath());
    }

    @Test
    void pkcs11_uri_missing_required_param_throws() {
        IllegalArgumentException e =
                assertThrows(
                        IllegalArgumentException.class,
                        () -> SigningKeyProviders.parsePkcs11Uri("pkcs11:lib=/x;slot=0"));
        assertEquals(true, e.getMessage().contains("requires lib= slot= alias="));
    }

    @Test
    void pkcs11_uri_invalid_slot_throws() {
        assertThrows(
                IllegalArgumentException.class,
                () -> SigningKeyProviders.parsePkcs11Uri("pkcs11:lib=/x;slot=notanumber;alias=k"));
    }

    @Test
    void pem_provider_derives_public_from_private(@TempDir Path tmp) throws Exception {
        Path key = writeTestPem(tmp);
        try (SigningKeyProvider provider = SigningKeyProviders.fromPemPath(key)) {
            PrivateKey priv = provider.privateKey();
            assertEquals("EC", priv.getAlgorithm());
            assertNotNull(provider.publicKey());
            assertEquals("EC", provider.publicKey().getAlgorithm());
        }
    }

    // ---- helper ----

    private static Path writeTestPem(Path dir) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();
        byte[] der = new PKCS8EncodedKeySpec(kp.getPrivate().getEncoded()).getEncoded();
        String b64 = Base64.getEncoder().encodeToString(der);
        String pem = "-----BEGIN PRIVATE KEY-----\n" + chunked(b64) + "-----END PRIVATE KEY-----\n";
        Path key = dir.resolve("test.pem");
        Files.writeString(key, pem);
        Files.setPosixFilePermissions(
                key,
                Set.of(
                                java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                                java.nio.file.attribute.PosixFilePermission.OWNER_WRITE)
                        .stream()
                        .collect(Collectors.toSet()));
        return key;
    }

    private static String chunked(String b64) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(i + 64, b64.length())).append('\n');
        }
        return sb.toString();
    }
}
