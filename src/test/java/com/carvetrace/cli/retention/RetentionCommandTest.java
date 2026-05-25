/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 * Proprietary commercial license.
 */
package com.carvetrace.cli.retention;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.cli.persistence.RocksDbCarveDataReader;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.protocol.lifecycle.proto.RetentionPolicyDeclaration;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Iterator;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class RetentionCommandTest {

    private static Path writeKey(Path dir) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();
        String b64 =
                Base64.getMimeEncoder(64, "\n".getBytes())
                        .encodeToString(kp.getPrivate().getEncoded());
        Path key = dir.resolve("op.pem");
        Files.writeString(
                key, "-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\n");
        return key;
    }

    @Test
    void apply_with_valid_policy_returns_zero(@TempDir Path tmp) throws IOException {
        Path policy = tmp.resolve("retention.yaml");
        Files.writeString(policy, "kind: older_than\nage_days: 540\n");

        StringWriter out = new StringWriter();
        CommandLine cmd = new CommandLine(new RetentionCommand());
        cmd.setOut(new PrintWriter(out));
        int rc =
                cmd.execute(
                        "apply",
                        "--policy",
                        policy.toString(),
                        "--source",
                        tmp.resolve("source").toString(),
                        "--archive",
                        "s3://bucket/year=2024/");
        assertEquals(0, rc, "successful exit");
        String output = out.toString();
        assertTrue(output.contains("kind: older_than"), "policy YAML echoed");
        assertTrue(output.contains("Delete from primary:   false"), "default delete=false");
    }

    @Test
    void apply_with_delete_from_primary_flag(@TempDir Path tmp) throws IOException {
        Path policy = tmp.resolve("p.yaml");
        Files.writeString(policy, "kind: keep_last\ncount: 1000000\n");
        StringWriter out = new StringWriter();
        CommandLine cmd = new CommandLine(new RetentionCommand());
        cmd.setOut(new PrintWriter(out));
        int rc =
                cmd.execute(
                        "apply",
                        "--policy",
                        policy.toString(),
                        "--source",
                        "/data",
                        "--archive",
                        "/archive",
                        "--delete-from-primary");
        assertEquals(0, rc);
        assertTrue(out.toString().contains("Delete from primary:   true"));
    }

    @Test
    void declare_emits_retention_policy_declaration_event(@TempDir Path tmp) throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writeKey(tmp);
        StringWriter so = new StringWriter();
        StringWriter se = new StringWriter();
        CommandLine cmd = new CommandLine(new RetentionCommand());
        cmd.setOut(new PrintWriter(so));
        cmd.setErr(new PrintWriter(se));
        int rc =
                cmd.execute(
                        "declare",
                        "--carve-data",
                        carve.toString(),
                        "--signing-key",
                        key.toString(),
                        "--default-retention-duration",
                        "P180D",
                        "--strategy",
                        "ARCHIVE",
                        "--legal-basis",
                        "GDPR Art. 5(1)(e) + EU AI Act Art. 12.3 minimum",
                        "--declared-by-operator",
                        "compliance-officer-001",
                        "--per-event-type-retention",
                        "ai.inference=P30D,ai.bias.monitoring=P3650D");
        assertEquals(0, rc, () -> "stderr: " + se);
        assertTrue(so.toString().contains("RetentionPolicyDeclaration written"));
        assertTrue(so.toString().contains("strategy=ARCHIVE"));
        assertTrue(so.toString().contains("default=P180D"));
        assertTrue(so.toString().contains("overrides=2"));

        // Verify the event landed in the chain with the expected schema_hash + parses as
        // RetentionPolicyDeclaration with the declared fields.
        try (RocksDbCarveDataReader reader =
                new RocksDbCarveDataReader(carve, RocksDbCarveDataReader.OpenMode.READ_ONLY)) {
            Iterator<RocksDbCarveDataReader.IndexedCarveEvent> it =
                    reader.events(Optional.empty(), Optional.empty());
            assertTrue(it.hasNext(), "chain must contain the declaration event");
            RocksDbCarveDataReader.IndexedCarveEvent ix = it.next();
            assertEquals(
                    java.util.HexFormat.of()
                            .formatHex(LifecycleSchemaHashes.RETENTION_POLICY_DECLARATION),
                    java.util.HexFormat.of().formatHex(ix.event().schemaHash()),
                    "schema_hash must match LifecycleSchemaHashes.RETENTION_POLICY_DECLARATION");
            RetentionPolicyDeclaration ev =
                    RetentionPolicyDeclaration.parseFrom(ix.event().payload());
            assertEquals("P180D", ev.getDefaultRetentionDuration());
            assertEquals("ARCHIVE", ev.getStrategy());
            assertEquals("compliance-officer-001", ev.getDeclaredByOperator());
            assertEquals(2, ev.getPerEventTypeRetentionCount());
            assertEquals("P30D", ev.getPerEventTypeRetentionOrThrow("ai.inference"));
            assertEquals("P3650D", ev.getPerEventTypeRetentionOrThrow("ai.bias.monitoring"));
            assertTrue(ev.getLegalBasis().contains("GDPR") && ev.getLegalBasis().contains("12.3"));
        }
    }

    @Test
    void declare_with_invalid_strategy_returns_nonzero(@TempDir Path tmp) throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writeKey(tmp);
        StringWriter se = new StringWriter();
        CommandLine cmd = new CommandLine(new RetentionCommand());
        cmd.setErr(new PrintWriter(se));
        int rc =
                cmd.execute(
                        "declare",
                        "--carve-data",
                        carve.toString(),
                        "--signing-key",
                        key.toString(),
                        "--default-retention-duration",
                        "P180D",
                        "--strategy",
                        "PURGE_HARD",
                        "--legal-basis",
                        "test",
                        "--declared-by-operator",
                        "test-operator");
        assertNotEquals(0, rc, "invalid strategy must exit non-zero");
        assertTrue(
                se.toString().contains("ARCHIVE | CRYPTO_SHRED | DELETE"),
                () -> "stderr must list allowed strategies. got: " + se);
    }

    @Test
    void missing_policy_file_returns_nonzero(@TempDir Path tmp) {
        StringWriter err = new StringWriter();
        CommandLine cmd = new CommandLine(new RetentionCommand());
        cmd.setErr(new PrintWriter(err));
        int rc =
                cmd.execute(
                        "apply",
                        "--policy",
                        tmp.resolve("missing.yaml").toString(),
                        "--source",
                        "/data",
                        "--archive",
                        "/archive");
        assertEquals(2, rc, "missing policy file returns rc=2");
        assertTrue(err.toString().contains("policy file not found"));
    }
}
