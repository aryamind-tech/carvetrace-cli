/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class ReconcileCommandTest {

    @Test
    void help_flag_lists_required_options() {
        StringWriter out = new StringWriter();
        CommandLine cmd = new CommandLine(new ReconcileCommand());
        cmd.setOut(new PrintWriter(out));
        int rc = cmd.execute("--help");
        assertEquals(0, rc);
        String usage = out.toString();
        assertTrue(usage.contains("--ctp"));
        assertTrue(usage.contains("--source"));
        assertTrue(usage.contains("--source-type"));
        assertTrue(usage.contains("--tx-id-column"));
        assertTrue(usage.contains("--compare-columns"));
    }

    @Test
    void missing_required_args_returns_nonzero() {
        StringWriter err = new StringWriter();
        CommandLine cmd = new CommandLine(new ReconcileCommand());
        cmd.setErr(new PrintWriter(err));
        int rc = cmd.execute(); // no args
        assertNotEquals(0, rc);
    }

    @Test
    void missing_ctp_file_returns_three(@TempDir Path tmp) {
        StringWriter err = new StringWriter();
        CommandLine cmd = new CommandLine(new ReconcileCommand());
        cmd.setErr(new PrintWriter(err));
        int rc =
                cmd.execute(
                        "--ctp", tmp.resolve("nonexistent.ctp").toString(),
                        "--source", "/dev/null",
                        "--source-type", "csv",
                        "--tx-id-column", "id",
                        "--compare-columns", "amount");
        assertEquals(3, rc, "missing ctp → exit 3 technical error");
        assertTrue(err.toString().contains("ctp file not found"));
    }

    @Test
    void jdbc_without_table_returns_three(@TempDir Path tmp) throws java.io.IOException {
        Path fakeCtp = tmp.resolve("fake.ctp");
        Files.writeString(fakeCtp, "stub");
        StringWriter err = new StringWriter();
        CommandLine cmd = new CommandLine(new ReconcileCommand());
        cmd.setErr(new PrintWriter(err));
        int rc =
                cmd.execute(
                        "--ctp", fakeCtp.toString(),
                        "--source", "jdbc:h2:mem:test",
                        "--source-type", "jdbc",
                        "--tx-id-column", "id",
                        "--compare-columns", "amount");
        assertEquals(3, rc, "jdbc without --table → exit 3");
        assertTrue(err.toString().contains("--table is required"));
    }

    @Test
    void unknown_source_type_returns_three(@TempDir Path tmp) throws java.io.IOException {
        Path fakeCtp = tmp.resolve("fake.ctp");
        Files.writeString(fakeCtp, "stub");
        StringWriter err = new StringWriter();
        CommandLine cmd = new CommandLine(new ReconcileCommand());
        cmd.setErr(new PrintWriter(err));
        int rc =
                cmd.execute(
                        "--ctp", fakeCtp.toString(),
                        "--source", "/dev/null",
                        "--source-type", "mongodb",
                        "--tx-id-column", "id",
                        "--compare-columns", "amount");
        assertEquals(3, rc);
        assertTrue(err.toString().contains("unknown --source-type"));
    }

    @Test
    void unknown_format_returns_three(@TempDir Path tmp) throws java.io.IOException {
        Path fakeCtp = tmp.resolve("fake.ctp");
        Files.writeString(fakeCtp, "stub");
        StringWriter err = new StringWriter();
        CommandLine cmd = new CommandLine(new ReconcileCommand());
        cmd.setErr(new PrintWriter(err));
        int rc =
                cmd.execute(
                        "--ctp", fakeCtp.toString(),
                        "--source", "/dev/null",
                        "--source-type", "csv",
                        "--tx-id-column", "id",
                        "--compare-columns", "amount",
                        "--format", "xml");
        assertEquals(3, rc);
        assertTrue(err.toString().contains("unknown --format"));
    }
}
