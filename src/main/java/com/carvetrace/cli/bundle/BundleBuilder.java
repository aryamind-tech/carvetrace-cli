/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.bundle;

import com.carvetrace.cli.bundle.BundleSpec.BundleFormat;
import com.carvetrace.cli.bundle.BundleSpec.ReportType;
import com.carvetrace.cli.key.SigningKeyProviders;
import com.carvetrace.sdk.key.SigningKeyProvider;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * CARVETRACE.V04.BUNDLE_EXPORT Phase 4a — orchestrator for v0.4 evidence bundles.
 *
 * <p>Composes the existing Phase 02 RICH_REPORTS renderers (PDF / JSON / XML / HTML / Markdown /
 * proto) into a single tamper-evident ZIP : signed manifest + rendered reports + raw chain events +
 * verification kit (script + README + producer public key + embedded verifier JAR).
 *
 * <p>Does NOT reuse the legacy v0.3-era {@code EvidencePackageCommand} — that command is keyed to
 * deprecated {@code .ctp} types and is unregistered (dead code). v0.5 cleanup tracked under TD-007.
 *
 * <p>Contract :
 *
 * <ul>
 *   <li>Single-pass : one chain walk produces the rendered reports + raw events bundle.
 *   <li>Privacy mode applied to RENDERED reports per their existing builders ; raw events always in
 *       internal mode (TD-012 ; see {@link RawEventsExporter}).
 *   <li>The producer's signing key signs both the embedded report's attestation AND the bundle's
 *       manifest. Same key, different payloads.
 *   <li>Output ZIP is self-contained — no network calls required for verification.
 * </ul>
 *
 * <p>This class delegates the per-report-type rendering to {@link CoverageReportBundlePopulator} or
 * {@link DecisionAuditReportBundlePopulator} (one per {@link ReportType}). Each populator knows how
 * to produce the right proto + renderer set ; this orchestrator handles the ZIP mechanics, manifest
 * assembly, and signing.
 */
public final class BundleBuilder {

    private static final HexFormat HEX = HexFormat.of();
    private static final DateTimeFormatter ISO_UTC = DateTimeFormatter.ISO_INSTANT;

    private final ReportBundlePopulator populator;

    public BundleBuilder(ReportBundlePopulator populator) {
        this.populator = Objects.requireNonNull(populator, "populator");
    }

    public static BundleBuilder forSpec(BundleSpec spec) {
        return new BundleBuilder(
                switch (spec.reportType()) {
                    case COVERAGE -> new CoverageReportBundlePopulator();
                    case DECISION_AUDIT -> new DecisionAuditReportBundlePopulator();
                });
    }

    /**
     * Build the bundle ZIP. Returns the path to the written file (equal to {@link
     * BundleSpec#outputPath()}).
     *
     * @throws IllegalStateException if {@code spec} requests a non-internal privacy mode (TD-012)
     */
    public Path buildBundle(BundleSpec spec) throws Exception {
        Objects.requireNonNull(spec, "spec");

        // 1. Load producer signing key + derive public key + fingerprint.
        SigningKeyProvider keyProvider = SigningKeyProviders.fromPemPath(spec.signingKeyPath());
        PrivateKey privateKey = keyProvider.privateKey();
        PublicKey publicKey = keyProvider.publicKey();
        byte[] fingerprint = BundleSigner.fingerprintOf(publicKey);

        // 2. Generate report formats. The populator owns the chain walk + signs the report
        //    attestation with the producer's key. Returns a map of format → bytes plus
        //    high-signal fields for the manifest (period UTC, framework mappings).
        ReportBundlePopulator.PopulatedReport populated =
                populator.populate(spec, privateKey, fingerprint);

        // 3. Export raw events (always internal mode per TD-012 — exporter REFUSES otherwise).
        RawEventsExporter.RawEventsExport rawExport =
                RawEventsExporter.export(
                        spec.carveDataDir(),
                        spec.fromHlc(),
                        spec.toHlc() == 0 ? Long.MAX_VALUE : spec.toHlc(),
                        spec.privacyMode());

        // 4. Compose the file set + compute SHA-256 of each.
        List<BundleFile> files = new ArrayList<>();
        // Rendered report formats requested by the spec.
        for (BundleFormat fmt : spec.formats()) {
            byte[] body = populated.formats().get(fmt);
            if (body == null) continue; // populator may decline a format (e.g. HTML for v0.4)
            files.add(new BundleFile(reportFileName(fmt), body));
        }
        // Raw chain data.
        files.add(new BundleFile("raw/events.proto", rawExport.eventsProtoBytes()));
        // SHIPPED 2026-05-21 — finding 1 of the bundle-cleanup work order : omit the
        // tsa_anchors.proto slot entirely when no anchors cover the period. The earlier
        // "always include the slot" plumbing produced a 0-byte file with the empty-bytes
        // SHA-256 (e3b0c442…) listed + signed in the manifest, requiring an auditor to
        // know the empty-hash convention to read "no TSA coverage". Honest absence beats
        // signed emptiness ; the COMPLIANCE_NOTE explains the absence in prose.
        if (rawExport.anchorCount() > 0) {
            files.add(new BundleFile("raw/tsa_anchors.proto", rawExport.tsaAnchorsProtoBytes()));
        }
        files.add(new BundleFile("raw/README.md", rawReadmeBytes(rawExport)));
        // Verification kit (Path α — unified on WASM, see VerificationKitGenerator javadoc).
        // Two consumption modes embedded in the bundle :
        //   Mode A : verify.html (browser, file:// compatible — WASM base64-inlined)
        //   Mode B : verify-cli.mjs + WASM/glue (Node CLI)
        // No JAR. No download. No external network at verification time. Closes TD-013
        // (minimal-verify profile obsolete — the WASM IS the minimal verifier) and TD-014
        // (Maven release versioning not in the bundle critical path anymore).
        files.add(
                new BundleFile(
                        "verification/public-key.pem",
                        VerificationKitGenerator.publicKeyToPem(publicKey)
                                .getBytes(StandardCharsets.UTF_8)));
        files.add(
                new BundleFile(
                        "verification/" + VerificationKitGenerator.FILE_VERIFY_HTML,
                        VerificationKitGenerator.verifyHtmlBytes()));
        files.add(
                new BundleFile(
                        "verification/" + VerificationKitGenerator.FILE_VERIFY_CLI,
                        VerificationKitGenerator.verifyCliBytes()));
        files.add(
                new BundleFile(
                        "verification/" + VerificationKitGenerator.FILE_WASM_GLUE,
                        VerificationKitGenerator.wasmGlueBytes()));
        files.add(
                new BundleFile(
                        "verification/" + VerificationKitGenerator.FILE_WASM_BINARY,
                        VerificationKitGenerator.wasmBinaryBytes()));
        files.add(
                new BundleFile(
                        "verification/README.md",
                        VerificationKitGenerator.verificationReadmeBytes()));
        // Compliance note — operator-facing context.
        String complianceNote =
                ComplianceNoteRenderer.render(
                        new ComplianceNoteRenderer.ComplianceNoteContext(
                                populated.generatedAtUtc(),
                                spec.producerId(),
                                populated.periodFromUtc(),
                                populated.periodToUtc(),
                                /* btcAnchorCount= */ 0,
                                rawExport.anchorCount(),
                                "configured",
                                /* maxEventToFirstAnchorGapSeconds= */ 0L,
                                spec.privacyMode().name().toLowerCase(Locale.ROOT)));
        files.add(
                new BundleFile(
                        "COMPLIANCE_NOTE.md", complianceNote.getBytes(StandardCharsets.UTF_8)));

        // 5. Build manifest. Ordering : sorted by path (deterministic).
        files.sort((a, b) -> a.path.compareTo(b.path));
        BundleManifest.Builder mb =
                BundleManifest.builder()
                        .bundleId(UUID.randomUUID().toString())
                        .generatedAt(populated.generatedAtUtc(), populated.generatedAtHlc())
                        .producer(
                                new BundleManifest.ProducerInfo(
                                        spec.producerId(),
                                        spec.producerId(),
                                        HEX.formatHex(fingerprint)))
                        .period(
                                new BundleManifest.Period(
                                        populated.periodFromUtc(), populated.periodToUtc()))
                        .privacyMode(spec.privacyMode().name().toLowerCase(Locale.ROOT))
                        .sampleSize(spec.sampleSize())
                        .samplingStrategy(spec.samplingStrategy())
                        .verificationInstructions(
                                new BundleManifest.VerificationInstructions(
                                        "ma.aryamind:carvetrace-verify-wasm:0.4.0",
                                        "https://github.com/aryamind-tech/carvetrace-verify-wasm",
                                        "verification/"
                                                + VerificationKitGenerator.FILE_VERIFY_HTML));
        for (String mapping : populated.frameworkMappings()) {
            mb.addFrameworkMapping(mapping);
        }
        for (BundleFile f : files) {
            mb.addFile(
                    new BundleManifest.FileEntry(
                            f.path, f.bytes.length, HEX.formatHex(sha256(f.bytes))));
        }
        BundleManifest manifest = mb.build();
        byte[] manifestBytes = manifest.toCanonicalBytes();

        // 6. Sign manifest.
        byte[] signature = BundleSigner.sign(manifestBytes, privateKey);

        // 7. Write ZIP. Manifest + signature first so a streaming verifier can start checking
        //    file SHA-256 declarations before reading the rest.
        try (ZipOutputStream zos =
                new ZipOutputStream(
                        Files.newOutputStream(spec.outputPath()), StandardCharsets.UTF_8)) {
            writeEntry(zos, "manifest.json", manifestBytes);
            writeEntry(zos, "bundle.sig", signature);
            for (BundleFile f : files) {
                writeEntry(zos, f.path, f.bytes);
            }
        }
        return spec.outputPath();
    }

    // ------------------------------------------------------------------
    // Internals
    // ------------------------------------------------------------------

    private record BundleFile(String path, byte[] bytes) {}

    private static String reportFileName(BundleFormat fmt) {
        return switch (fmt) {
            case PDF -> "report.pdf";
            case JSON -> "report.json";
            case XML -> "report.xml";
            case HTML -> "report.html";
            case MARKDOWN -> "report.md";
            case PROTO -> "report.proto";
        };
    }

    private static byte[] rawReadmeBytes(RawEventsExporter.RawEventsExport export) {
        // SHIPPED 2026-05-21 — finding 1 of the bundle-cleanup work order : the
        // tsa_anchors.proto file is omitted from the bundle when no anchors cover the
        // period. The README describes the file only when it's present, and surfaces
        // the absence explicitly otherwise so an auditor reading raw/README.md knows
        // the convention.
        String tsaAnchorsLine =
                export.anchorCount() > 0
                        ? "- `tsa_anchors.proto` : "
                                + export.anchorCount()
                                + " length-prefixed `TsaAnchor` proto messages covering the period.\n"
                                + "  Same framing convention.\n"
                        : "- `tsa_anchors.proto` : OMITTED — no RFC 3161 anchors covered this\n"
                                + "  period. The file is intentionally absent from the bundle (rather than\n"
                                + "  shipped as a signed zero-byte slot). Temporal attestation for events\n"
                                + "  in this bundle relies on the ECDSA per-event signatures + the Bitcoin\n"
                                + "  OTS layer described in `../COMPLIANCE_NOTE.md`.\n";
        String body =
                "# Raw signed events — independent verification\n\n"
                        + "This directory contains the original signed chain events covering the\n"
                        + "report period. They are exported in *internal* privacy mode in v0.4 :\n"
                        + "payload bytes are unmodified, ECDSA signatures verify directly against\n"
                        + "the producer's public key in `../verification/public-key.pem`.\n\n"
                        + "## Files\n\n"
                        + "- `events.proto` : "
                        + export.eventCount()
                        + " length-prefixed `CarveEvent` proto messages.\n"
                        + "  Each message is a 4-byte big-endian length followed by the raw\n"
                        + "  proto-binary bytes — concatenate-friendly framing, no wrapper proto.\n"
                        + tsaAnchorsLine
                        + "\n"
                        + "## Verifying these independently\n\n"
                        + "The embedded verifier (`../verification/carvetrace-verify-cli.jar`) reads\n"
                        + "these files and validates :\n\n"
                        + "1. Each event's `producer_signature` against the canonical event bytes\n"
                        + "   (including payload) using the producer's public key.\n"
                        + "2. The `parent_hash` chain linkage — every event's parent_hash must\n"
                        + "   match the SHA-256 of the canonical bytes of the preceding event.\n"
                        + "3. Each TSA anchor's RFC 3161 timestamp token against the QTSP's\n"
                        + "   public-key certificate chain.\n\n"
                        + "Reading these files independently (without the embedded verifier) :\n\n"
                        + "```python\n"
                        + "# Pseudocode — adapt to your protobuf library.\n"
                        + "import struct\n"
                        + "with open('events.proto', 'rb') as f:\n"
                        + "    while True:\n"
                        + "        hdr = f.read(4)\n"
                        + "        if not hdr: break\n"
                        + "        length = struct.unpack('>I', hdr)[0]\n"
                        + "        msg = f.read(length)\n"
                        + "        event = CarveEvent.parse(msg)\n"
                        + "        # verify event.producer_signature ...\n"
                        + "```\n";
        return body.getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void writeEntry(ZipOutputStream zos, String name, byte[] bytes)
            throws IOException {
        ZipEntry entry = new ZipEntry(name);
        // Reproducible bundles : pin the entry timestamp to an epoch-stable value so two
        // bundles produced from the same inputs are byte-identical (helps the Q8 byte-repro
        // test guard the canonicalisation contract). The ZIP-level metadata is informational —
        // the cryptographic integrity sits inside manifest.json + bundle.sig.
        entry.setTime(0L);
        zos.putNextEntry(entry);
        zos.write(bytes);
        zos.closeEntry();
    }

    /** Static utility for callers (rare — meant to be invoked via {@link #buildBundle}). */
    @SuppressWarnings("unused")
    private static String utcNow() {
        return ISO_UTC.format(Instant.now());
    }
}
