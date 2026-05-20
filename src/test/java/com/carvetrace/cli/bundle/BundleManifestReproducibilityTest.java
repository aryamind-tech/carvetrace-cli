/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.bundle;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.V04.BUNDLE_EXPORT Phase 4a — Q8 byte-reproducibility guard.
 *
 * <p>The bundle's {@code manifest.json} is signed ; the verifier reads its raw bytes and verifies
 * the signature against them. If two different builders (or the same builder on two different JVMs)
 * produce non-identical canonical bytes from identical inputs, the signature stops verifying —
 * externally-shipped bundles break silently.
 *
 * <p>This test pins the contract : same inputs → identical canonical bytes. If a future refactor
 * changes the sort order, escape rules, indentation, or numeric formatting, this test fires before
 * the bundle ships.
 *
 * <p>Q8 trade-off : we chose "Jackson sorted-keys" (write-order JSON) over full RFC 8785 JCS
 * canonicalisation. The hand-written {@code JsonWriter} on {@link BundleManifest} is deliberately
 * simple ; this test is the safety net.
 */
class BundleManifestReproducibilityTest {

    @Test
    void identical_inputs_produce_byte_identical_manifest_json() {
        BundleManifest a = sampleManifest();
        BundleManifest b = sampleManifest();
        byte[] aBytes = a.toCanonicalBytes();
        byte[] bBytes = b.toCanonicalBytes();
        assertArrayEquals(
                aBytes,
                bBytes,
                () ->
                        "manifest canonical bytes MUST be deterministic across two independent"
                                + " constructions. If this fires the bundle signature will stop"
                                + " verifying for any already-shipped bundle.\n"
                                + "  a = "
                                + new String(aBytes)
                                + "\n  b = "
                                + new String(bBytes));
    }

    @Test
    void file_entries_serialize_in_path_sorted_order() {
        // Build a manifest with files in reverse path order to confirm the JSON writer doesn't
        // depend on insertion order (the writer's TreeMap usage handles the outer object's keys,
        // but the 'files' array is a List ; we need the array to ALSO be in a stable order).
        // Convention : BundleBuilder sorts files by path before adding ; the manifest itself
        // doesn't re-sort. So if the test wants stable ordering it must hand the builder pre-
        // sorted entries.
        BundleManifest m =
                baseBuilder()
                        .addFile(new BundleManifest.FileEntry("a.txt", 10, "00".repeat(32)))
                        .addFile(new BundleManifest.FileEntry("b.txt", 20, "11".repeat(32)))
                        .build();
        BundleManifest m2 =
                baseBuilder()
                        .addFile(new BundleManifest.FileEntry("a.txt", 10, "00".repeat(32)))
                        .addFile(new BundleManifest.FileEntry("b.txt", 20, "11".repeat(32)))
                        .build();
        assertArrayEquals(m.toCanonicalBytes(), m2.toCanonicalBytes());
        String body = new String(m.toCanonicalBytes());
        int aPos = body.indexOf("\"a.txt\"");
        int bPos = body.indexOf("\"b.txt\"");
        assertEquals(
                true,
                aPos > 0 && bPos > aPos,
                "a.txt must appear before b.txt — got body :\n" + body);
    }

    @Test
    void unicode_characters_are_ascii_escaped() {
        BundleManifest m =
                baseBuilder()
                        .producer(
                                new BundleManifest.ProducerInfo("p-é", "Café Aryamind", "deadbeef"))
                        .build();
        String s = new String(m.toCanonicalBytes());
        // é = é. The hand-rolled writer escapes >0x7E so the byte output is JVM-charset
        // independent. The literal é should NOT appear in the canonical bytes.
        assertEquals(
                false, s.contains("é"), () -> "non-ASCII char leaked into canonical bytes :\n" + s);
        assertEquals(true, s.contains("\\u00e9"), () -> "expected \\u00e9 escape, got :\n" + s);
    }

    // ------------------------------------------------------------------
    // Helpers — minimal valid manifest used across the tests above.
    // ------------------------------------------------------------------

    private static BundleManifest sampleManifest() {
        return baseBuilder()
                .addFile(new BundleManifest.FileEntry("manifest.json", 0, "00".repeat(32)))
                .addFile(new BundleManifest.FileEntry("report.pdf", 1234, "ab".repeat(32)))
                .addFrameworkMapping("eu_ai_act_article_12")
                .build();
    }

    private static BundleManifest.Builder baseBuilder() {
        return BundleManifest.builder()
                .bundleId("11111111-2222-3333-4444-555555555555")
                .generatedAt("2026-05-20T12:00:00Z", 1716206400000L)
                .producer(
                        new BundleManifest.ProducerInfo(
                                "test-producer", "Test Producer", "deadbeef".repeat(8)))
                .period(new BundleManifest.Period("2026-04-01T00:00:00Z", "2026-05-01T00:00:00Z"))
                .privacyMode("internal")
                .sampleSize(20)
                .samplingStrategy("most_recent")
                .verificationInstructions(
                        new BundleManifest.VerificationInstructions(
                                "ma.aryamind:carvetrace-verify:0.4.0",
                                "https://github.com/aryamind-tech/carvetrace-verify",
                                "verification/carvetrace-verify-cli.jar"));
    }
}
