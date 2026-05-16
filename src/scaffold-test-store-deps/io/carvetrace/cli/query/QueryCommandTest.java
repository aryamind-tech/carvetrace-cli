/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 *
 * This file is part of Carvetrace commercial software.
 * Use is governed by the proprietary license at the repository root
 * (see LICENSE file). Commercial license terms apply.
 *
 * Unauthorized copying, distribution, modification, or use of this
 * file, via any medium, is strictly prohibited.
 */
package com.carvetrace.cli.query;

import static org.assertj.core.api.Assertions.assertThat;

import com.carvetrace.store.internal.index.IndexManager;
import com.carvetrace.store.internal.index.RocksDbIndex;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/**
 * End-to-end CLI integration test: opens a real RocksDB index, populates it via IndexManager, runs
 * the {@code carvetrace query} subcommand against it, asserts plain + JSON output formats.
 */
class QueryCommandTest {

    private static final byte[] SCHEMA = repeated((byte) 0xC0);

    @Test
    void queryByEventTypePrintsHexLines(@TempDir Path tmp) {
        Path producerRoot = tmp.resolve("payments");
        Path indexDir = producerRoot.resolve("index");

        // Populate the index off-CLI so the producer-side wiring isn't tested here.
        try (RocksDbIndex idx = new RocksDbIndex(indexDir);
                IndexManager mgr = new IndexManager(idx, 0L, false)) {
            mgr.recordPrimaryAppend(repeated((byte) 0x11), "payment.processed", 100L, SCHEMA);
            mgr.recordPrimaryAppend(repeated((byte) 0x22), "payment.processed", 200L, SCHEMA);
            mgr.recordPrimaryAppend(repeated((byte) 0x33), "order.placed", 150L, SCHEMA);
        }

        StringWriter outBuf = new StringWriter();
        StringWriter errBuf = new StringWriter();
        int exit = runCli(outBuf, errBuf, args(tmp, "payments", "--type", "payment.processed"));

        assertThat(exit).isZero();
        String[] lines = outBuf.toString().trim().split("\n");
        assertThat(lines).hasSize(2);
        assertThat(lines[0]).isEqualTo(HexFormat.of().formatHex(repeated((byte) 0x11)));
        assertThat(lines[1]).isEqualTo(HexFormat.of().formatHex(repeated((byte) 0x22)));
    }

    @Test
    void queryByEventTypeWithJson(@TempDir Path tmp) {
        Path indexDir = tmp.resolve("payments").resolve("index");
        try (RocksDbIndex idx = new RocksDbIndex(indexDir);
                IndexManager mgr = new IndexManager(idx, 0L, false)) {
            mgr.recordPrimaryAppend(repeated((byte) 0xAB), "evt", 100L, SCHEMA);
        }

        StringWriter outBuf = new StringWriter();
        StringWriter errBuf = new StringWriter();
        int exit = runCli(outBuf, errBuf, args(tmp, "payments", "--type", "evt", "--json"));

        assertThat(exit).isZero();
        String json = outBuf.toString().trim();
        assertThat(json).contains("\"filter\":\"BY_EVENT_TYPE_AND_TIME\"");
        assertThat(json).contains("\"count\":1");
        assertThat(json).contains(HexFormat.of().formatHex(repeated((byte) 0xAB)));
    }

    @Test
    void queryBySequenceRange(@TempDir Path tmp) {
        Path indexDir = tmp.resolve("payments").resolve("index");
        try (RocksDbIndex idx = new RocksDbIndex(indexDir);
                IndexManager mgr = new IndexManager(idx, 0L, false)) {
            for (int i = 0; i < 5; i++) {
                mgr.recordPrimaryAppend(repeated((byte) (0x10 + i)), "t", i, SCHEMA);
            }
        }

        StringWriter outBuf = new StringWriter();
        StringWriter errBuf = new StringWriter();
        int exit =
                runCli(outBuf, errBuf, args(tmp, "payments", "--from-seq", "1", "--to-seq", "3"));

        assertThat(exit).isZero();
        String[] lines = outBuf.toString().trim().split("\n");
        assertThat(lines).hasSize(3);
    }

    @Test
    void queryBySchemaHashHex(@TempDir Path tmp) {
        Path indexDir = tmp.resolve("payments").resolve("index");
        try (RocksDbIndex idx = new RocksDbIndex(indexDir);
                IndexManager mgr = new IndexManager(idx, 0L, false)) {
            mgr.recordPrimaryAppend(repeated((byte) 0xBE), "t", 100L, SCHEMA);
        }

        StringWriter outBuf = new StringWriter();
        StringWriter errBuf = new StringWriter();
        int exit =
                runCli(
                        outBuf,
                        errBuf,
                        args(tmp, "payments", "--schema", HexFormat.of().formatHex(SCHEMA)));

        assertThat(exit).isZero();
        String[] lines = outBuf.toString().trim().split("\n");
        assertThat(lines).hasSize(1);
        assertThat(lines[0]).isEqualTo(HexFormat.of().formatHex(repeated((byte) 0xBE)));
    }

    @Test
    void emptyResultPrintsNothing(@TempDir Path tmp) {
        Path indexDir = tmp.resolve("payments").resolve("index");
        try (RocksDbIndex idx = new RocksDbIndex(indexDir);
                IndexManager mgr = new IndexManager(idx, 0L, false)) {
            mgr.recordPrimaryAppend(repeated((byte) 0x01), "t", 1L, SCHEMA);
        }

        StringWriter outBuf = new StringWriter();
        StringWriter errBuf = new StringWriter();
        int exit = runCli(outBuf, errBuf, args(tmp, "payments", "--type", "non-existent"));

        assertThat(exit).isZero();
        assertThat(outBuf.toString()).isEmpty();
    }

    @Test
    void conflictingFiltersUsageError(@TempDir Path tmp) {
        Path indexDir = tmp.resolve("payments").resolve("index");
        try (RocksDbIndex idx = new RocksDbIndex(indexDir)) {
            // Just need an existing index path.
        }

        StringWriter outBuf = new StringWriter();
        StringWriter errBuf = new StringWriter();
        int exit = runCli(outBuf, errBuf, args(tmp, "payments", "--type", "t", "--from-seq", "0"));

        assertThat(exit).isEqualTo(CommandLine.ExitCode.USAGE);
        assertThat(errBuf.toString()).contains("conflicting filters");
    }

    @Test
    void invalidSchemaHexUsageError(@TempDir Path tmp) {
        Path indexDir = tmp.resolve("payments").resolve("index");
        try (RocksDbIndex idx = new RocksDbIndex(indexDir)) {
            // open + close to materialize the dir
        }

        StringWriter outBuf = new StringWriter();
        StringWriter errBuf = new StringWriter();
        int exit = runCli(outBuf, errBuf, args(tmp, "payments", "--schema", "not-hex"));

        assertThat(exit).isEqualTo(CommandLine.ExitCode.USAGE);
        assertThat(errBuf.toString()).contains("--schema");
    }

    private static String[] args(Path dataDir, String producer, String... rest) {
        String[] base = new String[] {"--data-dir", dataDir.toString(), "--producer", producer};
        String[] all = new String[base.length + rest.length];
        System.arraycopy(base, 0, all, 0, base.length);
        System.arraycopy(rest, 0, all, base.length, rest.length);
        return all;
    }

    private static int runCli(StringWriter out, StringWriter err, String[] args) {
        CommandLine cmd = new CommandLine(new QueryCommand());
        cmd.setOut(new PrintWriter(out));
        cmd.setErr(new PrintWriter(err));
        return cmd.execute(args);
    }

    private static byte[] repeated(byte b) {
        byte[] out = new byte[32];
        Arrays.fill(out, b);
        return out;
    }
}
