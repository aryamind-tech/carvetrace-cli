/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.verify;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.carvetrace.cli.report.ReportCommand;
import com.carvetrace.cli.spotlight.SpotlightCommand;
import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class VerifyCommandTest {

    private static int run(Object cmd, String... args) {
        CommandLine c = new CommandLine(cmd);
        c.setOut(new PrintWriter(new StringWriter()));
        c.setErr(new PrintWriter(new StringWriter()));
        return c.execute(args);
    }

    private static Path opPem(Path dir) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();
        byte[] pkcs8 = kp.getPrivate().getEncoded();
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(pkcs8);
        String pem = "-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\n";
        Path p = dir.resolve("op.pem");
        Files.writeString(p, pem);
        return p;
    }

    private static Path pubPem(Path opPem, Path dir) throws Exception {
        java.security.PrivateKey priv = com.carvetrace.cli.crypto.PemKeyLoader.loadPrivate(opPem);
        java.security.PublicKey pub =
                com.carvetrace.cli.crypto.PemKeyLoader.publicFromPrivate(priv);
        byte[] x509 = pub.getEncoded();
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(x509);
        String pem = "-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----\n";
        Path p = dir.resolve("op-pub.pem");
        Files.writeString(p, pem);
        return p;
    }

    @Test
    void verify_recognises_a_signed_report_pdf(@TempDir Path tmp) throws Exception {
        // Produce a chain.
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pkp = g.generateKeyPair();
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, pkp)) {
            ctx.writeEvent("{\"tx_id\":\"a\",\"amount\":1}".getBytes(), new byte[32], List.of());
        }
        // Sign a CanonicalReport PDF via `chain-audit-report` (the verb attests the local
        // RocksDB chain — no external source comparison). --allow-no-tsa keeps the test
        // offline ; VerifyCommand then returns 1 (warnings) because the report has no TSA
        // anchor.
        Path opKey = opPem(tmp);
        Path pubKey = pubPem(opKey, tmp);
        Path reportPdf = tmp.resolve("rep.pdf");
        int rcReport =
                run(
                        new ReportCommand(),
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--signing-key",
                        opKey.toString(),
                        "--output",
                        reportPdf.toString(),
                        "--format",
                        "pdf",
                        "--allow-no-tsa");
        assertEquals(0, rcReport);

        int rc = run(new VerifyCommand(), reportPdf.toString(), "--public-key", pubKey.toString());
        assertEquals(1, rc, "report without TSA anchors MUST return 1 (warnings) ; got " + rc);
    }

    @Test
    void verify_recognises_a_signed_spotlight_pdf(@TempDir Path tmp) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pkp = g.generateKeyPair();
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, pkp)) {
            ctx.writeEvent("{\"tx_id\":\"a\",\"amount\":1}".getBytes(), new byte[32], List.of());
            ctx.writeEvent("{\"tx_id\":\"b\",\"amount\":2}".getBytes(), new byte[32], List.of());
        }
        Path proof = tmp.resolve("p.pdf");
        int rcProve =
                run(
                        new SpotlightCommand(),
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--tx-id",
                        "b",
                        "--tx-id-field",
                        "tx_id",
                        "--output",
                        proof.toString(),
                        "--format",
                        "pdf");
        assertEquals(0, rcProve);

        int rc = run(new VerifyCommand(), proof.toString());
        assertEquals(0, rc, "valid spotlight MUST verify cleanly ; got " + rc);
    }

    @Test
    void verify_unknown_file_format_exits_3(@TempDir Path tmp) throws Exception {
        Path junk = tmp.resolve("junk.bin");
        Files.write(junk, new byte[] {0x00, 0x01, 0x02, 0x03, 0x04, 0x05});
        int rc = run(new VerifyCommand(), junk.toString());
        assertEquals(3, rc);
    }

    @Test
    void verify_missing_file_exits_3(@TempDir Path tmp) {
        int rc = run(new VerifyCommand(), tmp.resolve("nope.pdf").toString());
        assertEquals(3, rc);
    }
}
