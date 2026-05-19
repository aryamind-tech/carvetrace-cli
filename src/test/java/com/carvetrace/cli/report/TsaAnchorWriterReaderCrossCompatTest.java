/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.sdk.pro.spring.tsa.RocksDbTsaAnchorStore;
import com.google.protobuf.ByteString;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * CARVETRACE.V04.TSA_CADENCE_REFACTOR pre-commit audit P2 — proves binary compatibility between the
 * producer-side RocksDB writer ({@link RocksDbTsaAnchorStore}, in the Spring Boot starter) and the
 * CLI-side read-only opener ({@link TsaAnchorStoreReader}, in this module).
 *
 * <p>Both classes duplicate the RocksDB key format ({@code "tsa_anchor:" + zeroPadded20}) because
 * the CLI cannot depend on the Spring starter at runtime (uber-jar bloat). This test ensures that
 * any drift in the duplicated format either fails compilation, fails this test, or both — never
 * silent production breakage.
 *
 * <p>See {@code carvetrace/TECHNICAL_DEBT.md} TD-001 for the rationale and the trigger conditions
 * that would justify extracting a shared zero-Spring module.
 */
class TsaAnchorWriterReaderCrossCompatTest {

    @Test
    void writer_starter_and_reader_cli_share_identical_key_format(@TempDir Path tmp)
            throws Exception {
        Path dir = tmp.resolve("xcompat-tsa-anchors");
        // ---- WRITER side : production starter class ----
        try (RocksDbTsaAnchorStore writer = RocksDbTsaAnchorStore.open(dir)) {
            for (int i = 0; i < 3; i++) {
                long from = i * 100L;
                long to = from + 99L;
                writer.persistFreshAnchor(
                        TsaAnchor.newBuilder()
                                .setTsaProvider("Universign")
                                .setTsaTokenDer(ByteString.copyFrom(new byte[] {1, 2, 3}))
                                .setAnchorTimeHlc(1_700_000_000L + i)
                                .setChainHeadAtAnchor(ByteString.copyFrom(new byte[32]))
                                .setCoversChainSeqFrom(from)
                                .setCoversChainSeqTo(to)
                                .build());
            }
        }
        // ---- READER side : production CLI class, opened on the same directory ----
        try (TsaAnchorStoreReader reader = TsaAnchorStoreReader.openReadOnly(dir)) {
            List<TsaAnchor> all = reader.anchorsForRange(0L, 299L);
            assertEquals(3, all.size(), "reader must surface all 3 anchors the writer persisted");
            // Ordering by covers_chain_seq_to ascending (the documented key ordering).
            assertEquals(99L, all.get(0).getCoversChainSeqTo());
            assertEquals(199L, all.get(1).getCoversChainSeqTo());
            assertEquals(299L, all.get(2).getCoversChainSeqTo());
            // Round-trip of all the proto fields.
            assertEquals("Universign", all.get(0).getTsaProvider());
            assertEquals(3, all.get(0).getTsaTokenDer().size());
            assertEquals(1_700_000_000L, all.get(0).getAnchorTimeHlc());
        }
        // Range-window narrowing — proves the reader's seek + lower-bound break logic
        // sees what the writer indexed.
        try (TsaAnchorStoreReader reader = TsaAnchorStoreReader.openReadOnly(dir)) {
            List<TsaAnchor> middleOnly = reader.anchorsForRange(150L, 150L);
            assertEquals(1, middleOnly.size());
            assertEquals(199L, middleOnly.get(0).getCoversChainSeqTo());
        }
        // Empty-range query returns empty (no straggler artefacts).
        try (TsaAnchorStoreReader reader = TsaAnchorStoreReader.openReadOnly(dir)) {
            assertTrue(reader.anchorsForRange(500L, 999L).isEmpty());
        }
    }

    /**
     * Self-audit gap #7 extension : the cross-compat invariant also covers {@link
     * TsaAnchorStoreReader#mostRecent()} and {@link TsaAnchorStoreReader#lastAnchoredChainSeq()},
     * which feed {@code TsaScheduler.ensureFreshAnchorForReport}'s reuse-vs-mint decision. A bug in
     * either method would silently degrade the report-time safety net (always mint instead of
     * reuse, or vice versa).
     */
    @Test
    void writer_starter_and_reader_cli_agree_on_most_recent_and_last_anchored_seq(@TempDir Path tmp)
            throws Exception {
        Path dir = tmp.resolve("xcompat-tsa-anchors-recents");

        try (RocksDbTsaAnchorStore writer = RocksDbTsaAnchorStore.open(dir)) {
            // 3 anchors with strictly increasing covers_chain_seq_to.
            for (int i = 0; i < 3; i++) {
                long from = i * 100L;
                long to = from + 99L;
                writer.persistFreshAnchor(
                        TsaAnchor.newBuilder()
                                .setTsaProvider("Universign")
                                .setTsaTokenDer(ByteString.copyFromUtf8("token-" + i))
                                .setAnchorTimeHlc(1_700_000_000L + i)
                                .setChainHeadAtAnchor(ByteString.copyFrom(new byte[32]))
                                .setCoversChainSeqFrom(from)
                                .setCoversChainSeqTo(to)
                                .build());
            }
        }

        try (TsaAnchorStoreReader reader = TsaAnchorStoreReader.openReadOnly(dir)) {
            // mostRecent must return the highest covers_chain_seq_to anchor.
            Optional<TsaAnchor> recent = reader.mostRecent();
            assertTrue(recent.isPresent());
            assertEquals(
                    299L,
                    recent.get().getCoversChainSeqTo(),
                    "reader mostRecent must surface the anchor with highest chain_seq_to"
                            + " written by starter");

            // lastAnchoredChainSeq must equal the highest covers_chain_seq_to.
            long lastSeq = reader.lastAnchoredChainSeq();
            assertEquals(
                    299L,
                    lastSeq,
                    "reader lastAnchoredChainSeq must equal the highest covers_chain_seq_to"
                            + " written by starter");
        }
    }
}
