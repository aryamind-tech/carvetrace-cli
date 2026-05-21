/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.bundle;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.cli.aiact.ModelRegisterCommand;
import com.carvetrace.cli.article12.AiEvidenceCoverageReportCommand;
import com.carvetrace.cli.reconcile.report.PemKeyLoader;
import com.carvetrace.cli.verify.VerifyBundleCommand;
import com.carvetrace.verify.bundle.BundleVerificationResult;
import com.carvetrace.verify.bundle.BundleVerifier;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/**
 * CARVETRACE.V04.BUNDLE_EXPORT Phase 4a — end-to-end tests for the bundle export + verify cycle.
 *
 * <p>Pins :
 *
 * <ul>
 *   <li><b>Round-trip</b> : seeded chain → {@code coverage-report --format bundle} → verify-bundle
 *       returns VERIFIED.
 *   <li><b>Tamper detection</b> : modify a file inside the ZIP → verify returns FAILED with a
 *       per-file mismatch.
 *   <li><b>Manifest tamper</b> : modify {@code manifest.json} → verify returns FAILED with a
 *       signature-invalid message.
 *   <li><b>Q3 privacy refusal</b> : {@code --format bundle --privacy-mode auditor} returns exit 2
 *       with the TD-012 reason message.
 *   <li><b>Bundle structure</b> : ZIP contains the expected entries (manifest.json, bundle.sig,
 *       report.pdf / .json / .xml / .proto, raw/events.proto, raw/tsa_anchors.proto, raw/README.md,
 *       verification/carvetrace-verify-cli.jar, verification/public-key.pem,
 *       verification/verify.sh, verification/README.md, COMPLIANCE_NOTE.md).
 *   <li><b>e2e dispatch test</b> for the bundle format on coverage-report (operator-mandated, same
 *       lesson as the latent bug 986604a — any new format dispatch needs an e2e guard).
 * </ul>
 */
class BundleIntegrationTest {

    @Test
    void coverage_report_bundle_round_trip_verifies(@TempDir Path tmp) throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writePem(tmp);
        seedEvents(carve, key, 3);

        Path bundle = tmp.resolve("evidence-bundle.zip");
        StringWriter so = new StringWriter();
        StringWriter se = new StringWriter();
        int rc =
                run(
                        new AiEvidenceCoverageReportCommand(),
                        so,
                        se,
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--signing-key",
                        key.toString(),
                        "--output",
                        bundle.toString(),
                        "--format",
                        "bundle",
                        "--producer-id",
                        "bundle-integration");
        assertEquals(0, rc, () -> "coverage-report --format bundle MUST succeed. stderr : " + se);
        assertTrue(Files.exists(bundle), "bundle file written");

        PublicKey pub = PemKeyLoader.publicFromPrivate(PemKeyLoader.loadPrivate(key));
        BundleVerificationResult result = BundleVerifier.verify(bundle, pub);
        assertTrue(
                result.overallVerified(),
                () -> "round-trip bundle MUST verify ; got\n" + result.renderSummary());
    }

    @Test
    void bundle_contains_expected_zip_entries(@TempDir Path tmp) throws Exception {
        Path bundle = buildSampleBundle(tmp);
        Set<String> entries = new HashSet<>();
        try (ZipFile zf = new ZipFile(bundle.toFile())) {
            var it = zf.entries();
            while (it.hasMoreElements()) {
                ZipEntry e = it.nextElement();
                entries.add(e.getName());
            }
        }
        // Required core entries.
        assertTrue(
                entries.contains("manifest.json"), () -> "missing manifest.json — got " + entries);
        assertTrue(entries.contains("bundle.sig"), () -> "missing bundle.sig — got " + entries);
        // SHIPPED 2026-05-21 — finding 2 of the bundle-cleanup work order : the default
        // rendered set narrowed from {PDF, JSON, XML, PROTO} to {PDF, PROTO}. PROTO is
        // the canonical signed record ; PDF is the human presentation. JSON / XML are
        // opt-in convenience via `--bundle-formats pdf,json,xml`.
        assertTrue(entries.contains("report.pdf"), "missing report.pdf");
        assertTrue(entries.contains("report.proto"), "missing report.proto");
        assertFalse(
                entries.contains("report.json"),
                "report.json must NOT ship by default (opt-in via --bundle-formats)");
        assertFalse(
                entries.contains("report.xml"),
                "report.xml must NOT ship by default (opt-in via --bundle-formats)");
        assertTrue(entries.contains("raw/events.proto"), "missing raw/events.proto");
        // SHIPPED 2026-05-21 — finding 1 of the bundle-cleanup work order : the
        // `raw/tsa_anchors.proto` slot is OMITTED from the bundle when no anchors cover
        // the period (was previously shipped as a signed zero-byte file). The
        // seedEvents helper writes no anchors, so this bundle must omit the slot.
        // See bundle_includes_tsa_anchors_when_period_has_coverage below for the
        // present-when-anchors-exist invariant.
        assertFalse(
                entries.contains("raw/tsa_anchors.proto"),
                "raw/tsa_anchors.proto must be OMITTED when no anchors covered the period");
        assertTrue(entries.contains("raw/README.md"), "missing raw/README.md");
        assertTrue(entries.contains("COMPLIANCE_NOTE.md"), "missing COMPLIANCE_NOTE.md");
        // Path α (Étape 2) : the verifier is the WASM crate, embedded directly in the
        // bundle. No JAR. No verify.sh-download. Two consumption modes inside verification/ :
        //   Mode A (browser): verify.html (self-contained, file:// compatible)
        //   Mode B (Node CLI): verify-cli.mjs + raw WASM + Node-target glue
        assertTrue(
                !entries.contains("verification/carvetrace-verify-cli.jar"),
                "JAR must not be embedded (Path α retired the JAR — WASM is the verifier of record)");
        assertTrue(
                !entries.contains("verification/verify.sh"),
                "verify.sh must not be present (Path α replaces shell download with embedded WASM)");
        assertTrue(entries.contains("verification/public-key.pem"), "missing public-key.pem");
        assertTrue(
                entries.contains("verification/verify.html"), "missing browser-mode verify.html");
        assertTrue(
                entries.contains("verification/verify-cli.mjs"),
                "missing Node-mode verify-cli.mjs");
        assertTrue(
                entries.contains("verification/carvetrace_verify_wasm.js"),
                "missing Node wasm-bindgen glue (verify-cli.mjs requires it)");
        assertTrue(
                entries.contains("verification/carvetrace_verify_wasm_bg.wasm"),
                "missing embedded WASM verifier binary");
        assertTrue(entries.contains("verification/README.md"), "missing verification/README.md");

        // SHIPPED 2026-05-21 — finding 1 anti-regression : the manifest itself must not
        // list raw/tsa_anchors.proto when the file is omitted. Otherwise a verifier
        // walking files[] would 404 looking for it.
        String manifest;
        try (ZipFile zf = new ZipFile(bundle.toFile())) {
            try (var in = zf.getInputStream(zf.getEntry("manifest.json"))) {
                manifest = new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            }
        }
        assertFalse(
                manifest.contains("raw/tsa_anchors.proto"),
                "manifest.json must NOT list raw/tsa_anchors.proto when file is omitted");
        assertFalse(
                manifest.contains("report.json"),
                "manifest.json must NOT list report.json under default formats");
        assertFalse(
                manifest.contains("report.xml"),
                "manifest.json must NOT list report.xml under default formats");
        // COMPLIANCE_NOTE explains the TSA absence in prose (finding 1's "absence
        // explained, not silent" requirement).
        String complianceNote;
        try (ZipFile zf = new ZipFile(bundle.toFile())) {
            try (var in = zf.getInputStream(zf.getEntry("COMPLIANCE_NOTE.md"))) {
                complianceNote =
                        new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            }
        }
        assertTrue(
                complianceNote.contains("No RFC 3161 anchors covered")
                        || complianceNote.contains("tsa_anchors.proto"),
                "COMPLIANCE_NOTE must surface the no-TSA-anchors-for-this-period case in prose");
    }

    /**
     * SHIPPED 2026-05-21 — finding 1 positive-case pin : when at least one TSA anchor covers the
     * period, the bundle MUST ship {@code raw/tsa_anchors.proto} with the length-prefixed anchor
     * bytes. The previous "always include the slot" plumbing was replaced with
     * "include-when-covered, omit-when-empty" ; this test guards the include-when-covered side.
     */
    @Test
    void bundle_includes_tsa_anchors_when_period_has_coverage(@TempDir Path tmp) throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writePem(tmp);
        seedEvents(carve, key, 2);

        // Pre-seed one synthetic anchor file under carve/anchors/. TsaAnchorFileReader
        // recognises `anchor-*.tsaa` files containing a serialized TsaAnchor proto.
        // We construct a minimal anchor with implicit-full-coverage semantics
        // (covers_chain_seq_from = 0, to = 0 → "covers the whole chain known at anchor
        // time" per RawEventsExporter.export()'s implicit-coverage filter).
        Path anchorsDir = carve.resolve("anchors");
        Files.createDirectories(anchorsDir);
        com.carvetrace.protocol.report.proto.TsaAnchor anchor =
                com.carvetrace.protocol.report.proto.TsaAnchor.newBuilder()
                        .setAnchorTimeHlc(System.currentTimeMillis())
                        .setTsaProvider("test-tsa")
                        .build();
        Files.write(anchorsDir.resolve("anchor-test.tsaa"), anchor.toByteArray());

        Path bundle = tmp.resolve("bundle-with-anchors.zip");
        StringWriter so = new StringWriter();
        StringWriter se = new StringWriter();
        int rc =
                run(
                        new AiEvidenceCoverageReportCommand(),
                        so,
                        se,
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--signing-key",
                        key.toString(),
                        "--output",
                        bundle.toString(),
                        "--format",
                        "bundle",
                        "--producer-id",
                        "anchor-test");
        assertEquals(0, rc, () -> "bundle with anchors MUST succeed. stderr : " + se);

        Set<String> entries = new HashSet<>();
        try (ZipFile zf = new ZipFile(bundle.toFile())) {
            var it = zf.entries();
            while (it.hasMoreElements()) {
                entries.add(it.nextElement().getName());
            }
        }
        assertTrue(
                entries.contains("raw/tsa_anchors.proto"),
                "raw/tsa_anchors.proto MUST be present when at least one anchor covers the period");

        // And the round-trip must still verify.
        PublicKey pub = PemKeyLoader.publicFromPrivate(PemKeyLoader.loadPrivate(key));
        BundleVerificationResult result = BundleVerifier.verify(bundle, pub);
        assertTrue(
                result.overallVerified(),
                () -> "anchor-bearing bundle must verify ; got\n" + result.renderSummary());
    }

    /**
     * SHIPPED 2026-05-21 — finding 2 override pin : {@code --bundle-formats pdf,json,xml} MUST
     * still produce all four files (PDF + JSON + XML + PROTO ; PROTO is forced). Guards the
     * "operator can opt in" half of the finding-2 narrowing.
     */
    @Test
    void bundle_formats_override_restores_json_and_xml(@TempDir Path tmp) throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writePem(tmp);
        seedEvents(carve, key, 2);
        Path bundle = tmp.resolve("bundle-all-formats.zip");
        StringWriter so = new StringWriter();
        StringWriter se = new StringWriter();
        int rc =
                run(
                        new AiEvidenceCoverageReportCommand(),
                        so,
                        se,
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--signing-key",
                        key.toString(),
                        "--output",
                        bundle.toString(),
                        "--format",
                        "bundle",
                        "--bundle-formats",
                        "pdf,json,xml",
                        "--producer-id",
                        "format-override-test");
        assertEquals(0, rc, () -> "bundle with format override MUST succeed. stderr : " + se);

        Set<String> entries = new HashSet<>();
        try (ZipFile zf = new ZipFile(bundle.toFile())) {
            var it = zf.entries();
            while (it.hasMoreElements()) {
                entries.add(it.nextElement().getName());
            }
        }
        assertTrue(entries.contains("report.pdf"), "report.pdf must be present");
        assertTrue(entries.contains("report.json"), "report.json must be present under override");
        assertTrue(entries.contains("report.xml"), "report.xml must be present under override");
        assertTrue(entries.contains("report.proto"), "report.proto must be present (forced)");
    }

    @Test
    void tampering_a_file_inside_the_bundle_invalidates_verification(@TempDir Path tmp)
            throws Exception {
        Path bundle = buildSampleBundle(tmp);
        Path key = tmp.resolve("op.pem");
        PublicKey pub = PemKeyLoader.publicFromPrivate(PemKeyLoader.loadPrivate(key));

        // Confirm baseline verification passes.
        assertTrue(BundleVerifier.verify(bundle, pub).overallVerified(), "baseline must verify");

        // Tamper : flip a byte in report.pdf inside the ZIP. Easiest way without a ZIP library
        // rewrite : build a brand-new ZIP from the original with the pdf entry replaced.
        Path tampered = tmp.resolve("evidence-bundle-tampered.zip");
        try (ZipFile zin = new ZipFile(bundle.toFile());
                var zout =
                        new java.util.zip.ZipOutputStream(
                                Files.newOutputStream(tampered),
                                java.nio.charset.StandardCharsets.UTF_8)) {
            var it = zin.entries();
            while (it.hasMoreElements()) {
                ZipEntry e = it.nextElement();
                byte[] body;
                try (var in = zin.getInputStream(e)) {
                    body = in.readAllBytes();
                }
                if ("report.pdf".equals(e.getName()) && body.length > 0) {
                    body[0] = (byte) (body[0] ^ 0xff); // flip first byte
                }
                var ne = new ZipEntry(e.getName());
                ne.setTime(0L);
                zout.putNextEntry(ne);
                zout.write(body);
                zout.closeEntry();
            }
        }
        BundleVerificationResult result = BundleVerifier.verify(tampered, pub);
        assertFalse(
                result.overallVerified(),
                "tampered bundle MUST fail verification ; full result : " + result.renderSummary());
        assertTrue(
                String.join("\n", result.failures()).contains("report.pdf"),
                () -> "failure list should call out report.pdf ; got : " + result.failures());
    }

    @Test
    void tampering_the_manifest_invalidates_signature(@TempDir Path tmp) throws Exception {
        Path bundle = buildSampleBundle(tmp);
        Path key = tmp.resolve("op.pem");
        PublicKey pub = PemKeyLoader.publicFromPrivate(PemKeyLoader.loadPrivate(key));

        Path tampered = tmp.resolve("evidence-bundle-manifest-tampered.zip");
        try (ZipFile zin = new ZipFile(bundle.toFile());
                var zout =
                        new java.util.zip.ZipOutputStream(
                                Files.newOutputStream(tampered),
                                java.nio.charset.StandardCharsets.UTF_8)) {
            var it = zin.entries();
            while (it.hasMoreElements()) {
                ZipEntry e = it.nextElement();
                byte[] body;
                try (var in = zin.getInputStream(e)) {
                    body = in.readAllBytes();
                }
                if ("manifest.json".equals(e.getName())) {
                    String s = new String(body, java.nio.charset.StandardCharsets.UTF_8);
                    s =
                            s.replaceFirst(
                                    "\"bundle_version\":\\s*\"1.0\"",
                                    "\"bundle_version\": \"9.9\"");
                    body = s.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                }
                var ne = new ZipEntry(e.getName());
                ne.setTime(0L);
                zout.putNextEntry(ne);
                zout.write(body);
                zout.closeEntry();
            }
        }
        BundleVerificationResult result = BundleVerifier.verify(tampered, pub);
        assertFalse(result.overallVerified(), "manifest tamper MUST fail signature verification");
        assertTrue(
                String.join("\n", result.failures()).toLowerCase().contains("signature")
                        || String.join("\n", result.failures()).toLowerCase().contains("invalid"),
                () -> "failure should indicate signature/invalid ; got : " + result.failures());
    }

    @Test
    void privacy_mode_auditor_is_refused_with_TD012_message(@TempDir Path tmp) throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writePem(tmp);
        seedEvents(carve, key, 2);

        Path bundle = tmp.resolve("bundle-refused.zip");
        StringWriter so = new StringWriter();
        StringWriter se = new StringWriter();
        int rc =
                run(
                        new AiEvidenceCoverageReportCommand(),
                        so,
                        se,
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--signing-key",
                        key.toString(),
                        "--output",
                        bundle.toString(),
                        "--format",
                        "bundle",
                        "--privacy-mode",
                        "auditor");
        assertEquals(2, rc, () -> "bundle + auditor mode MUST return exit 2. stderr : " + se);
        String err = se.toString();
        assertTrue(
                err.toLowerCase().contains("internal privacy mode")
                        || err.toLowerCase().contains("internal"),
                () -> "error text must explain internal-only restriction. Got : " + err);
        assertTrue(
                err.contains("TD-012")
                        || err.toLowerCase().contains("v0.5")
                        || err.toLowerCase().contains("signature"),
                () ->
                        "error text must point at TD-012 / v0.5 deferral or signature reason. Got : "
                                + err);
        assertFalse(Files.exists(bundle), "no bundle file produced when refused");
    }

    @Test
    void verify_bundle_cli_reports_VERIFIED_for_a_valid_bundle(@TempDir Path tmp) throws Exception {
        Path bundle = buildSampleBundle(tmp);
        // Extract the public-key.pem from inside the bundle (mirrors what an external auditor
        // would do — the bundle ships its own public-key.pem).
        Path keyOut = tmp.resolve("extracted-public-key.pem");
        try (ZipFile zf = new ZipFile(bundle.toFile())) {
            ZipEntry e = zf.getEntry("verification/public-key.pem");
            try (var in = zf.getInputStream(e)) {
                Files.write(keyOut, in.readAllBytes());
            }
        }
        StringWriter so = new StringWriter();
        StringWriter se = new StringWriter();
        int rc =
                run(
                        new VerifyBundleCommand(),
                        so,
                        se,
                        bundle.toString(),
                        "--public-key",
                        keyOut.toString());
        assertEquals(
                0, rc, () -> "verify-bundle CLI MUST return 0 for a valid bundle. stderr : " + se);
        assertTrue(
                so.toString().contains("VERIFIED"),
                () -> "expected VERIFIED in stdout. Got : " + so);
    }

    @Test
    void bundle_verifier_catches_report_attestation_signed_by_a_different_key(@TempDir Path tmp)
            throws Exception {
        // Post-RECON BundleVerifier scope upgrade (option A) : the verifier validates the
        // embedded report.proto's own ECDSA attestation, not just the bundle envelope. This
        // test pins the scope — a bundle signed by KEY A but verified with KEY B's public key
        // must FAIL even if the manifest+files match the declared SHA-256s. Without this
        // upgrade, a malicious bundle could carry a wrong-key report and the verifier would
        // still say "VERIFIED" because manifest-only checks would pass.
        Path bundle = buildSampleBundle(tmp);
        // Generate an unrelated key pair ; the original signing key is at tmp.resolve("op.pem")
        // (written by buildSampleBundle via writePem). Verifying the bundle with THIS new
        // public key should fail — both the manifest signature AND the embedded report
        // attestation were signed by the original key.
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair wrongKp = g.generateKeyPair();
        BundleVerificationResult result = BundleVerifier.verify(bundle, wrongKp.getPublic());
        assertFalse(
                result.overallVerified(),
                () -> "bundle verified with WRONG key must fail. Got : " + result.renderSummary());
    }

    @Test
    void bundle_verifier_summary_explicitly_scopes_what_is_and_is_not_verified(@TempDir Path tmp)
            throws Exception {
        // Post-RECON option B addendum : the verdict text must explicitly scope what IS and
        // ISN'T verified. A bare "VERIFIED" without scope could mislead auditors into thinking
        // per-event signatures + TSA tokens have been checked when they haven't. This test
        // pins the honest verdict wording.
        Path bundle = buildSampleBundle(tmp);
        Path key = tmp.resolve("op.pem");
        PublicKey pub = PemKeyLoader.publicFromPrivate(PemKeyLoader.loadPrivate(key));
        BundleVerificationResult result = BundleVerifier.verify(bundle, pub);
        assertTrue(result.overallVerified(), "baseline must verify");
        String summary = result.renderSummary();
        assertTrue(
                summary.contains("Scope") && summary.contains("Not yet verified"),
                () -> "verdict must explicitly scope what's verified vs not. Got :\n" + summary);
        assertTrue(
                summary.contains("per-event chain signatures") && summary.contains("RFC 3161"),
                () -> "verdict must call out per-event + TSA deferrals. Got :\n" + summary);
    }

    @Test
    void decision_audit_report_bundle_format_returns_v05_deferral_message(@TempDir Path tmp)
            throws Exception {
        // CARVETRACE.V04.BUNDLE_EXPORT Phase 4a — symmetry-side guard. The Q2 decision was
        // "coverage only for v0.4 ; decision-audit deferred to v0.5". This test pins that the
        // refusal path is wired (no silent acceptance) AND surfaces the v0.5 / TD-012 hint.
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writePem(tmp);
        seedEvents(carve, key, 1);

        Path out = tmp.resolve("decision-audit-bundle.zip");
        StringWriter so = new StringWriter();
        StringWriter se = new StringWriter();
        int rc =
                run(
                        new com.carvetrace.cli.annexiv.AiDecisionAuditReportCommand(),
                        so,
                        se,
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--signing-key",
                        key.toString(),
                        "--output",
                        out.toString(),
                        "--format",
                        "bundle",
                        "--producer-id",
                        "bundle-decision-audit");
        assertNotEquals(0, rc, "decision-audit --format bundle MUST NOT succeed in v0.4");
        assertTrue(
                se.toString().contains("v0.5") || se.toString().contains("deferred"),
                () -> "stderr should mention v0.5 / deferred. Got : " + se);
        assertTrue(
                se.toString().contains("coverage-report"),
                () -> "stderr should point at coverage-report as the v0.4 workaround. Got : " + se);
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static Path buildSampleBundle(@TempDir Path tmp) throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = tmp.resolve("op.pem");
        if (!Files.exists(key)) key = writePem(tmp);
        seedEvents(carve, key, 2);
        Path bundle = tmp.resolve("evidence-bundle.zip");
        StringWriter so = new StringWriter();
        StringWriter se = new StringWriter();
        int rc =
                run(
                        new AiEvidenceCoverageReportCommand(),
                        so,
                        se,
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--signing-key",
                        key.toString(),
                        "--output",
                        bundle.toString(),
                        "--format",
                        "bundle",
                        "--producer-id",
                        "bundle-test");
        assertEquals(0, rc, () -> "buildSampleBundle helper failed. stderr : " + se);
        assertNotNull(bundle);
        return bundle;
    }

    private static void seedEvents(Path carve, Path key, int n) throws Exception {
        for (int i = 0; i < n; i++) {
            StringWriter so = new StringWriter();
            StringWriter se = new StringWriter();
            int rc =
                    run(
                            new ModelRegisterCommand(),
                            so,
                            se,
                            "--carve-data",
                            carve.toString(),
                            "--signing-key",
                            key.toString(),
                            "--model-id",
                            "bundle-seed-" + i,
                            "--version",
                            "1.0." + i,
                            "--version-hash",
                            "a".repeat(64),
                            "--framework",
                            "pytorch",
                            "--domain",
                            "essential_services",
                            "--status",
                            "ACTIVE",
                            "--operator-org-id",
                            "bundle-org");
            if (rc != 0) throw new AssertionError("seed event " + i + " failed : " + se);
        }
    }

    private static int run(Object cmd, StringWriter out, StringWriter err, String... args) {
        CommandLine c = new CommandLine(cmd);
        c.setOut(new PrintWriter(out));
        c.setErr(new PrintWriter(err));
        return c.execute(args);
    }

    private static Path writePem(Path dir) throws Exception {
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
}
