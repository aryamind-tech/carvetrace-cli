/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.reconcile;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class ReconcileE2ECsvTest {

    private int runCli(String... args) {
        CommandLine cmd = new CommandLine(new ReconcileCommand());
        cmd.setOut(new PrintWriter(new StringWriter()));
        cmd.setErr(new PrintWriter(new StringWriter()));
        return cmd.execute(args);
    }

    @Test
    void csv_perfect_match(@TempDir Path tmp) throws IOException {
        Path csv = tmp.resolve("source.csv");
        Files.writeString(csv,
                "tx_id,amount,merchant\n"
                        + "tx-1,100,m-A\n"
                        + "tx-2,200,m-B\n");
        Path ctp = tmp.resolve("evidence.ctp");
        Files.writeString(ctp,
                "[{\"tx_id\":\"tx-1\",\"amount\":100,\"merchant\":\"m-A\",\"hlc\":1},"
                        + "{\"tx_id\":\"tx-2\",\"amount\":200,\"merchant\":\"m-B\",\"hlc\":2}]");
        int rc = runCli(
                "--ctp", ctp.toString(),
                "--source", csv.toString(),
                "--source-type", "csv",
                "--tx-id-column", "tx_id",
                "--compare-columns", "amount,merchant");
        assertEquals(0, rc);
    }

    @Test
    void csv_missing_proof_in_csv(@TempDir Path tmp) throws IOException {
        Path csv = tmp.resolve("source.csv");
        Files.writeString(csv,
                "tx_id,amount\n"
                        + "tx-1,100\n"
                        + "tx-99,999\n");  // not in ctp
        Path ctp = tmp.resolve("evidence.ctp");
        Files.writeString(ctp,
                "[{\"tx_id\":\"tx-1\",\"amount\":100,\"hlc\":1}]");
        int rc = runCli(
                "--ctp", ctp.toString(),
                "--source", csv.toString(),
                "--source-type", "csv",
                "--tx-id-column", "tx_id",
                "--compare-columns", "amount");
        assertEquals(1, rc, "tx-99 in csv but not in ctp → exit 1");
    }
}
