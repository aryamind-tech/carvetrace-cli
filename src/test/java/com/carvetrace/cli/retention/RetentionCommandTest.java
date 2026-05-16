/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 * Proprietary commercial license.
 */
package com.carvetrace.cli.retention;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class RetentionCommandTest {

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
