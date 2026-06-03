/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.cli.crypto.PemKeyLoader;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.protocol.report.proto.EventManifestEntry;
import com.carvetrace.protocol.report.proto.HumanOversightReference;
import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
import com.carvetrace.verify.report.AttestationVerifier;
import com.carvetrace.verify.report.render.RenderedReport;
import com.carvetrace.verify.report.render.RenderedReportParser;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/**
 * USER.REPORT.UPGRADE.V2 Phase 1 — coverage for the v0.1.2 additive CanonicalReport fields surfaced
 * by {@code carvetrace report}.
 */
class ReportCommandV012ExtensionTest {

    private static int run(String... args) {
        CommandLine cmd = new CommandLine(new ReportCommand());
        cmd.setOut(new PrintWriter(new StringWriter()));
        cmd.setErr(new PrintWriter(new StringWriter()));
        return cmd.execute(args);
    }

    /** Variant that prints stderr to System.err for diagnostic on unexpected exits. */
    private static int runWithStderr(String... args) {
        CommandLine cmd = new CommandLine(new ReportCommand());
        cmd.setOut(new PrintWriter(new StringWriter()));
        StringWriter errBuf = new StringWriter();
        cmd.setErr(new PrintWriter(errBuf));
        int rc = cmd.execute(args);
        if (rc != 0) {
            System.err.println(">>> ReportCommand exit=" + rc + " stderr=" + errBuf);
        }
        return rc;
    }

    private static Path writePkcs8PemForNewKey(Path dir) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();
        byte[] pkcs8 = kp.getPrivate().getEncoded();
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(pkcs8);
        String pem = "-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\n";
        Path keyFile = dir.resolve("op.pem");
        Files.writeString(keyFile, pem);
        return keyFile;
    }

    private static CanonicalReport runReportAndParse(Path tmp, String... extraFlags)
            throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pkp = g.generateKeyPair();
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, pkp)) {
            // 3 plain events.
            ctx.writeEvent("a-1".getBytes(), new byte[32], List.of());
            ctx.writeEvent("a-2".getBytes(), new byte[32], List.of());
            ctx.writeEvent("a-3".getBytes(), new byte[32], List.of());
            // 1 oversight-shaped event. CARVETRACE.SCHEMA_INTEGRITY Piece 0 follow-up
            // (2026-06-03) — emits the typed HumanOversightEvent proto stamped with the
            // signed HUMAN_OVERSIGHT schema_hash, not the historical text-format blob with
            // zero schema_hash (that path was removed alongside the text-prefix heuristic).
            byte[] oversightPayload =
                    com.carvetrace.protocol.ai.proto.HumanOversightEvent.newBuilder()
                            .setInferenceEventHash(
                                    com.google.protobuf.ByteString.copyFrom(new byte[32]))
                            .setReviewerId("reviewer-x")
                            .setAction(com.carvetrace.protocol.ai.proto.OversightAction.APPROVE)
                            .setRationale("looks good")
                            .setReviewedHlc(123L)
                            .setReviewerKeyFingerprint(
                                    com.google.protobuf.ByteString.copyFrom(new byte[32]))
                            .setReviewerSignature(
                                    com.google.protobuf.ByteString.copyFrom(new byte[32]))
                            .build()
                            .toByteArray();
            ctx.writeEvent(
                    oversightPayload,
                    com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                    List.of());
        }
        Path opKey = writePkcs8PemForNewKey(tmp);
        Path out = tmp.resolve("report.json");
        String[] baseArgs = {
            "--carve-data",
            carve.toString(),
            "--read-only",
            "--signing-key",
            opKey.toString(),
            "--output",
            out.toString(),
            "--format",
            "json",
            // ANCHOR_SIMPLIFICATION : TSA is mandatory ; tests opt out unless they
            // explicitly cover the TSA path with their own --tsa-provider-url.
            "--allow-no-tsa"
        };
        String[] allArgs = new String[baseArgs.length + extraFlags.length];
        System.arraycopy(baseArgs, 0, allArgs, 0, baseArgs.length);
        System.arraycopy(extraFlags, 0, allArgs, baseArgs.length, extraFlags.length);
        int rc = run(allArgs);
        assertEquals(0, rc, "report should exit 0 on a healthy chain");
        byte[] bytes = Files.readAllBytes(out);
        RenderedReport r = RenderedReportParser.parse(bytes);
        return r.report();
    }

    @Test
    void event_manifest_reflects_real_events(@TempDir Path tmp) throws Exception {
        CanonicalReport report = runReportAndParse(tmp);
        // 4 events total (3 plain + 1 oversight). Manifest covers all.
        assertEquals(4, report.getEventManifestCount(), "manifest must include every event");
        // chain_seq is 0-based and monotonic.
        for (int i = 0; i < 4; i++) {
            assertEquals(
                    i, report.getEventManifest(i).getChainSeq(), "chain_seq must equal position");
        }
        // event_hash must be 32 bytes and non-zero (we wrote real events).
        EventManifestEntry first = report.getEventManifest(0);
        assertEquals(32, first.getEventHash().size(), "event_hash must be 32 bytes");
        assertFalse(
                first.getEventHash().equals(com.google.protobuf.ByteString.copyFrom(new byte[32])),
                "event_hash MUST NOT be all-zero (a real event was written)");
        // payload_digest must be SHA-256 of the first payload "a-1".
        byte[] expectedDigest =
                MessageDigest.getInstance("SHA-256").digest("a-1".getBytes(StandardCharsets.UTF_8));
        assertEquals(
                com.google.protobuf.ByteString.copyFrom(expectedDigest),
                first.getPayloadDigest(),
                "payload_digest must be SHA-256 of the raw event payload");
        // hlc_utc must be a valid ISO-8601 instant for the event hlc.
        assertTrue(
                first.getHlcUtc().endsWith("Z"),
                "hlc_utc must end with Z (ISO-8601 UTC): " + first.getHlcUtc());
    }

    @Test
    void oversight_reference_extracted_from_oversight_payload(@TempDir Path tmp) throws Exception {
        CanonicalReport report = runReportAndParse(tmp);
        assertEquals(
                1,
                report.getOversightReferencesCount(),
                "exactly one oversight-shaped event was written");
        HumanOversightReference ref = report.getOversightReferences(0);
        assertEquals("APPROVE", ref.getAction());
        assertEquals("looks good", ref.getRationale());
        assertEquals(64, ref.getReviewerFingerprint().length(), "fingerprint hex is 64 chars");
        assertEquals(
                32,
                ref.getReferencedEventHash().size(),
                "referenced_event_hash decoded to 32 bytes");
    }

    @Test
    void event_type_classifier_tags_oversight_events(@TempDir Path tmp) throws Exception {
        CanonicalReport report = runReportAndParse(tmp);
        // Last entry is the oversight event ; first 3 are plain.
        assertEquals("", report.getEventManifest(0).getEventType());
        assertEquals("", report.getEventManifest(1).getEventType());
        assertEquals("", report.getEventManifest(2).getEventType());
        // Piece 0 follow-up : the typed proto stamped with HUMAN_OVERSIGHT classifies as
        // "ai.oversight" (the registered label), not the legacy "ai.oversight.review"
        // (which was the text-heuristic return value, now removed).
        assertEquals("ai.oversight", report.getEventManifest(3).getEventType());
    }

    @Test
    void producer_context_flags_propagate_to_report(@TempDir Path tmp) throws Exception {
        CanonicalReport report =
                runReportAndParse(
                        tmp,
                        "--producer-id",
                        "acme-payments",
                        "--producer-display-name",
                        "Acme Payments — EU Shard",
                        "--shard-id",
                        "7",
                        "--source-name",
                        "postgres-payments-prod");
        assertEquals("acme-payments", report.getProducerId());
        assertEquals("Acme Payments — EU Shard", report.getProducerDisplayName());
        assertEquals(7, report.getProducerShardId());
        assertEquals("postgres-payments-prod", report.getSourceName());
    }

    @Test
    void source_name_defaults_to_carve_data_basename(@TempDir Path tmp) throws Exception {
        CanonicalReport report = runReportAndParse(tmp);
        // The fixture writes events to {tmp}/carve/, so the default source_name is "carve".
        assertEquals("carve", report.getSourceName());
    }

    @Test
    void utc_mirrors_are_iso8601(@TempDir Path tmp) throws Exception {
        CanonicalReport report = runReportAndParse(tmp);
        assertTrue(report.getPeriodFromUtc().endsWith("Z"));
        assertTrue(report.getPeriodToUtc().endsWith("Z"));
        assertTrue(report.getGeneratedAtUtc().endsWith("Z"));
    }

    @Test
    void range_completeness_commitment_populated(@TempDir Path tmp) throws Exception {
        CanonicalReport report = runReportAndParse(tmp);
        // 4 events written ; range covers chain_seq 0..3.
        assertEquals(32, report.getRangeMerkleRoot().size(), "range_merkle_root MUST be 32 bytes");
        assertEquals(0, report.getRangeFirstSeq());
        assertEquals(3, report.getRangeLastSeq());
        // First event has no parent → pre_range_chain_head is the genesis sentinel (32 zero bytes).
        assertEquals(32, report.getPreRangeChainHead().size());
        for (byte b : report.getPreRangeChainHead().toByteArray()) {
            assertEquals(0, b, "pre_range_chain_head for the first event MUST be genesis sentinel");
        }
        // Post-chain-head must equal the last manifest entry's event_hash.
        assertEquals(report.getEventManifest(3).getEventHash(), report.getPostRangeChainHead());
        // And the report's chain_root must equal that too (range ends at the chain head).
        assertEquals(report.getChainRoot(), report.getPostRangeChainHead());
    }

    @Test
    void range_completeness_verifier_passes_for_freshly_produced_report(@TempDir Path tmp)
            throws Exception {
        // End-to-end : the producer-emitted report must satisfy the verifier we ship.
        CanonicalReport report = runReportAndParse(tmp);
        com.carvetrace.verify.report.RangeCompletenessVerifier.Result res =
                com.carvetrace.verify.report.RangeCompletenessVerifier.verify(report);
        assertTrue(
                res.ok(),
                () ->
                        "fresh report from ReportCommand must satisfy RangeCompletenessVerifier: "
                                + res);
    }

    @Test
    void allow_no_tsa_sets_attempted_and_succeeded_to_false(@TempDir Path tmp) throws Exception {
        // ANCHOR_SIMPLIFICATION : with --allow-no-tsa the report is generated without a
        // TSA call ; both proto flags surface attempted=false to make the absence visible
        // to a verifier.
        CanonicalReport r = runReportAndParse(tmp);
        assertFalse(r.getTsaAnchorNowAttempted());
        assertFalse(r.getTsaAnchorNowSucceeded());
    }

    @Test
    void tsa_mandatory_success_path_via_mock_server(@TempDir Path tmp) throws Exception {
        // ANCHOR_SIMPLIFICATION : TSA is now MANDATORY for report generation. This test
        // exercises the success path against a self-contained mock RFC 3161 TSA running on
        // an ephemeral localhost port. No --allow-no-tsa, no --tsa-anchor-now — TSA fires
        // unconditionally and the embedded anchor proves it.
        try (MockTsaHttpServer mock = MockTsaHttpServer.start()) {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair pkp = g.generateKeyPair();
            Path carve = tmp.resolve("carve");
            Files.createDirectories(carve);
            try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, pkp)) {
                ctx.writeEvent("e".getBytes(), new byte[32], List.of());
            }
            Path opKey = writePkcs8PemForNewKey(tmp);
            Path out = tmp.resolve("with-tsa.json");
            int rc =
                    run(
                            "--carve-data",
                            carve.toString(),
                            "--read-only",
                            "--signing-key",
                            opKey.toString(),
                            "--output",
                            out.toString(),
                            "--format",
                            "json",
                            "--tsa-provider-url",
                            mock.url());
            assertEquals(0, rc, "TSA-success report MUST exit 0");
            RenderedReport rendered = RenderedReportParser.parse(Files.readAllBytes(out));
            CanonicalReport r = rendered.report();
            assertTrue(r.getTsaAnchorNowAttempted());
            assertTrue(
                    r.getTsaAnchorNowSucceeded(),
                    "mock TSA must succeed → succeeded flag must be true");
            assertTrue(
                    r.getTsaAnchorsCount() >= 1,
                    "at least one anchor must be embedded — got " + r.getTsaAnchorsCount());
            assertTrue(
                    r.getTsaAnchorsList().stream()
                            .anyMatch(a -> a.getTsaProvider().startsWith("custom-")),
                    "embedded anchor MUST come from the mock provider");
        }
    }

    @Test
    void tsa_failure_aborts_report_with_exit_4(@TempDir Path tmp) throws Exception {
        // ANCHOR_SIMPLIFICATION : TSA failure now aborts report generation with exit code 4
        // (was exit 0 with surfaced flag in v0.3-pre). Verifies the new contract by pointing
        // at an unreachable provider URL — TsaClient.requestToken will throw and the command
        // must exit non-zero before any report file is written.
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pkp = g.generateKeyPair();
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, pkp)) {
            ctx.writeEvent("e".getBytes(), new byte[32], List.of());
        }
        Path opKey = writePkcs8PemForNewKey(tmp);
        Path out = tmp.resolve("should-not-exist.json");
        int rc =
                run(
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--signing-key",
                        opKey.toString(),
                        "--output",
                        out.toString(),
                        "--format",
                        "json",
                        // Unreachable port — TSA will fail definitively.
                        "--tsa-provider-url",
                        "http://127.0.0.1:1/unreachable");
        assertEquals(4, rc, "TSA failure without --allow-no-tsa MUST exit 4");
        assertFalse(
                Files.exists(out),
                "no report file may be written when TSA fails (exit before write)");
    }

    @Test
    void tsa_anchor_store_dir_aggregates_scheduled_anchors_plus_report_time(@TempDir Path tmp)
            throws Exception {
        // CARVETRACE.V04.TSA_CADENCE_REFACTOR Phase 5 — when --tsa-anchor-store-dir is set,
        // the report aggregates every scheduled TSA anchor whose covers_chain_seq range
        // overlaps the report's chain_seq period, PLUS the always-on report-time fresh anchor.
        // Pre-populates the RocksDB store with 3 scheduled anchors then verifies all 3 + the
        // mock-provider fresh one end up in the report.
        try (MockTsaHttpServer mock = MockTsaHttpServer.start()) {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair pkp = g.generateKeyPair();
            Path carve = tmp.resolve("carve");
            Files.createDirectories(carve);
            try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, pkp)) {
                for (int i = 0; i < 5; i++) {
                    ctx.writeEvent(("event-" + i).getBytes(), new byte[32], List.of());
                }
            }
            // Pre-populate the anchor store with 3 scheduled anchors with broad ranges that
            // are GUARANTEED to overlap whatever chain_seq window the walk produces (the
            // RocksDbCarveDataReader's chainPosition semantics are an internal detail we
            // don't want this test coupled to).
            Path anchorStore = tmp.resolve("tsa-anchors");
            populateAnchorStore(
                    anchorStore,
                    new long[][] {{0, 1000}, {1001, 2000}, {2001, 3000}},
                    new String[] {"DigiCert", "DigiCert", "Sectigo"});

            Path opKey = writePkcs8PemForNewKey(tmp);
            Path out = tmp.resolve("aggregated.json");
            int rc =
                    runWithStderr(
                            "--carve-data",
                            carve.toString(),
                            "--read-only",
                            "--signing-key",
                            opKey.toString(),
                            "--output",
                            out.toString(),
                            "--format",
                            "json",
                            "--tsa-provider-url",
                            mock.url(),
                            "--tsa-anchor-store-dir",
                            anchorStore.toString());
            assertEquals(0, rc);
            RenderedReport rendered = RenderedReportParser.parse(Files.readAllBytes(out));
            CanonicalReport r = rendered.report();
            // The 5-event chain produces a single chain_seq window. The store has 3 anchors
            // with broad ranges that one or more overlap that window. At minimum we expect
            // the first-range [0..1000] anchor + the report-time fresh anchor = 2 total ; if
            // the chain happens to land in multiple anchor windows we'd see more, but never
            // fewer.
            assertTrue(
                    r.getTsaAnchorsCount() >= 2,
                    "expected scheduled anchor + fresh report-time anchor, got "
                            + r.getTsaAnchorsCount());
            long fromMock =
                    r.getTsaAnchorsList().stream()
                            .filter(a -> a.getTsaProvider().startsWith("custom-"))
                            .count();
            long fromStore =
                    r.getTsaAnchorsList().stream()
                            .filter(
                                    a ->
                                            a.getTsaProvider().equals("DigiCert")
                                                    || a.getTsaProvider().equals("Sectigo"))
                            .count();
            assertEquals(1, fromMock, "exactly one anchor from the mock report-time provider");
            assertTrue(fromStore >= 1, "at least one scheduled anchor aggregated from store");
            // The fresh anchor MUST have its covers_chain_seq populated (not the default 0).
            // The exact value depends on chainPosition() semantics ; we just assert
            // from <= to and to >= 0.
            r.getTsaAnchorsList().stream()
                    .filter(a -> a.getTsaProvider().startsWith("custom-"))
                    .findFirst()
                    .ifPresent(
                            fresh -> {
                                assertTrue(
                                        fresh.getCoversChainSeqFrom()
                                                <= fresh.getCoversChainSeqTo(),
                                        "from <= to invariant");
                                assertTrue(
                                        fresh.getCoversChainSeqTo() >= 0,
                                        "to must be a valid chain_seq");
                            });
        }
    }

    /**
     * Helper that writes raw {@link com.carvetrace.protocol.report.proto.TsaAnchor} entries to a
     * fresh RocksDB directory using the same key format as the producer-side {@code
     * RocksDbTsaAnchorStore} (must stay in sync — see {@code TsaAnchorStoreReader} for the
     * format-coupling caveat).
     */
    private static void populateAnchorStore(Path path, long[][] ranges, String[] providers)
            throws Exception {
        Files.createDirectories(path);
        org.rocksdb.RocksDB.loadLibrary();
        org.rocksdb.Options opts = new org.rocksdb.Options().setCreateIfMissing(true);
        try (org.rocksdb.RocksDB db =
                org.rocksdb.RocksDB.open(opts, path.toAbsolutePath().toString())) {
            for (int i = 0; i < ranges.length; i++) {
                long from = ranges[i][0];
                long to = ranges[i][1];
                com.carvetrace.protocol.report.proto.TsaAnchor anchor =
                        com.carvetrace.protocol.report.proto.TsaAnchor.newBuilder()
                                .setAnchorTimeHlc(1_700_000_000_000L + i * 1_000L)
                                .setChainHeadAtAnchor(
                                        com.google.protobuf.ByteString.copyFrom(new byte[32]))
                                .setTsaTokenDer(
                                        com.google.protobuf.ByteString.copyFrom(new byte[32]))
                                .setTsaProvider(providers[i])
                                .setCoversChainSeqFrom(from)
                                .setCoversChainSeqTo(to)
                                .build();
                String padded = String.format("%020d", Math.max(0L, to));
                byte[] key =
                        ("tsa_anchor:" + padded).getBytes(java.nio.charset.StandardCharsets.UTF_8);
                db.put(key, anchor.toByteArray());
            }
        } finally {
            opts.close();
        }
    }

    @Test
    void signed_v012_report_still_verifies(@TempDir Path tmp) throws Exception {
        // The signer covers SHA-256(deterministic-proto-bytes); the new fields are part of those
        // bytes, so the signature must verify even though we populate them.
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pkp = g.generateKeyPair();
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, pkp)) {
            ctx.writeEvent("only".getBytes(), new byte[32], List.of());
        }
        Path opKey = writePkcs8PemForNewKey(tmp);
        Path out = tmp.resolve("r.pdf");
        int rc =
                run(
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--signing-key",
                        opKey.toString(),
                        "--output",
                        out.toString(),
                        "--format",
                        "pdf",
                        "--producer-display-name",
                        "Display Name",
                        "--source-name",
                        "src-name",
                        "--allow-no-tsa");
        assertEquals(0, rc);
        RenderedReport rendered = RenderedReportParser.parse(Files.readAllBytes(out));
        PublicKey pub = PemKeyLoader.publicFromPrivate(PemKeyLoader.loadPrivate(opKey));
        AttestationVerifier.Result res =
                AttestationVerifier.verify(rendered.report(), rendered.attestation(), pub);
        assertTrue(
                res.ok(),
                () -> "v0.1.2 report with populated extension fields must still verify : " + res);
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x & 0xff));
        return sb.toString();
    }
}
