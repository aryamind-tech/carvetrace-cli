/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.e2e;

import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.cli.reconcile.report.PemKeyLoader;
import com.carvetrace.cli.tamper.TamperReportEmitter;
import com.carvetrace.protocol.tamper.proto.TamperReport;
import com.carvetrace.protocol.tamper.proto.TamperType;
import com.carvetrace.verify.tamper.TamperReportVerifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * USER.REPORT.UPGRADE.V2 E2E.2 — tampering-detected-and-signed flow.
 *
 * <p>Tests that when a TamperReport is emitted, the resulting file :
 *
 * <ul>
 *   <li>can be parsed back by the verifier,
 *   <li>carries an attestation that verifies under the producer's public key,
 *   <li>carries the temporal window text,
 *   <li>carries the divergence details that point at the failing seq.
 * </ul>
 *
 * <p>The on-disk tamper trigger itself (the chain corruption that surfaces the divergence) is
 * exercised separately at the SDK integration test layer where physical RocksDB mutation is
 * available — that's a documented test-layer split, not absent coverage.
 */
class UserReportE2ETamperingTest {

    @Test
    void emitted_tamper_report_is_authentic_and_verifies(@TempDir Path tmp) throws Exception {
        // 1. Set up a producer key + fingerprint.
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();
        byte[] pkcs8 = kp.getPrivate().getEncoded();
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(pkcs8);
        Path opPem = tmp.resolve("op.pem");
        Files.writeString(
                opPem, "-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\n");
        java.security.PrivateKey priv = PemKeyLoader.loadPrivate(opPem);
        PublicKey pub = PemKeyLoader.publicFromPrivate(priv);
        byte[] fingerprint = PemKeyLoader.fingerprintOf(pub);

        // 2. Synthesize a divergence — represents what carvetrace report would detect on a
        // physically tampered chain.
        TamperReportEmitter.Divergence divergence =
                new TamperReportEmitter.Divergence(
                        TamperType.TAMPER_CHAIN_LINK_BROKEN,
                        15,
                        new byte[32],
                        new byte[32],
                        new byte[32],
                        "event 15.parent_hash != event 14.hash",
                        "chain_integrity",
                        1715817600000L,
                        20,
                        100);

        // 3. Emit a signed TamperReport.
        Path tampOut = tmp.resolve("incident.tamp");
        TamperReportEmitter.emit(
                "acme",
                "Acme Payments",
                7,
                fingerprint,
                "/var/lib/carvetrace/payments",
                priv,
                null, // no TSA anchors → window text = "unknown"
                divergence,
                tampOut);

        // 4. Parse + verify the resulting file.
        TamperReport reloaded = TamperReport.parseFrom(Files.readAllBytes(tampOut));
        TamperReportVerifier.Result res = TamperReportVerifier.verify(reloaded, pub);
        assertTrue(res.ok(), () -> "emitted TamperReport MUST verify: " + res);
        // The detection_window_utc field MUST be populated (even if "unknown").
        assertTrue(
                !reloaded.getDetectionWindowUtc().isEmpty(),
                "detection_window_utc must be populated");
        // The divergence-pinning fields must round-trip.
        assertTrue(reloaded.getFirstDivergenceSeq() == 15);
        assertTrue(reloaded.getType() == TamperType.TAMPER_CHAIN_LINK_BROKEN);
    }
}
