/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class ReconcileE2EJsonTest {

    private int runCli(String... args) {
        CommandLine cmd = new CommandLine(new ReconcileCommand());
        cmd.setOut(new PrintWriter(new StringWriter()));
        cmd.setErr(new PrintWriter(new StringWriter()));
        return cmd.execute(args);
    }

    @Test
    void json_perfect_match(@TempDir Path tmp) throws IOException {
        Path src = tmp.resolve("source.json");
        Files.writeString(
                src,
                "[{\"id\":\"tx-1\",\"modelVersion\":\"v1.0\",\"decision\":\"APPROVE\"},"
                        + "{\"id\":\"tx-2\",\"modelVersion\":\"v1.0\",\"decision\":\"REJECT\"}]");
        Path ctp = tmp.resolve("evidence.ctp");
        Files.writeString(
                ctp,
                "[{\"id\":\"tx-1\",\"modelVersion\":\"v1.0\",\"decision\":\"APPROVE\",\"hlc\":1},"
                        + "{\"id\":\"tx-2\",\"modelVersion\":\"v1.0\",\"decision\":\"REJECT\",\"hlc\":2}]");
        int rc =
                runCli(
                        "--ctp", ctp.toString(),
                        "--source", src.toString(),
                        "--source-type", "json",
                        "--tx-id-column", "id",
                        "--compare-columns", "modelVersion,decision");
        assertEquals(0, rc);
    }

    @Test
    void json_decision_tampered(@TempDir Path tmp) throws IOException {
        Path src = tmp.resolve("source.json");
        Files.writeString(src, "[{\"id\":\"tx-1\",\"decision\":\"REJECT\"}]"); // source says REJECT
        Path ctp = tmp.resolve("evidence.ctp");
        Files.writeString(
                ctp,
                "[{\"id\":\"tx-1\",\"decision\":\"APPROVE\",\"hlc\":1}]"); // ctp claims APPROVE
        int rc =
                runCli(
                        "--ctp", ctp.toString(),
                        "--source", src.toString(),
                        "--source-type", "json",
                        "--tx-id-column", "id",
                        "--compare-columns", "decision");
        assertEquals(2, rc, "decision tampered → exit 2");
    }
}
