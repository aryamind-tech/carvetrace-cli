/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.bundle;

import com.carvetrace.sdk.report.decoder.PrivacyMode;
import java.nio.file.Path;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;

/**
 * CARVETRACE.V04.BUNDLE_EXPORT Phase 4a — input record for {@link BundleBuilder#buildBundle}.
 *
 * <p>Field semantics :
 *
 * <ul>
 *   <li>{@code reportType} — which command produced the bundle ({@code coverage-report} for AI
 *       evidence coverage / Article 12, {@code decision-audit-report} for Annex IV decision audit).
 *       Recorded in the manifest's {@code framework_mappings_present} hint.
 *   <li>{@code fromHlc} / {@code toHlc} — report period bounds in epoch-millis ({@code toHlc=0}
 *       means {@code Long.MAX_VALUE} / no upper bound, mirroring the CLI commands).
 *   <li>{@code privacyMode} — passed through to the report renderers ; the {@link
 *       com.carvetrace.cli.bundle.RawEventsExporter} REFUSES anything other than {@link
 *       PrivacyMode#INTERNAL} (TD-012 — re-pseudonymizing payload bytes would break the per-event
 *       ECDSA signature + chain hash linkage ; the wrapper-resign path is v0.5).
 *   <li>{@code sampleSize}, {@code samplingStrategy} — rich-report knobs forwarded to the report
 *       builder.
 *   <li>{@code formats} — which rendered formats to include inside the ZIP. {@link
 *       BundleFormat#PROTO} is always included (it's the canonical machine-readable record signed
 *       by the producer ; auditors verifying forensically only need this + the public key + the
 *       verifier). Default rendered format is {@link BundleFormat#PDF} alone — the human-readable
 *       presentation of the canonical content. JSON / XML are optional convenience presentations
 *       (same content as PDF and PROTO, different parsers) and ship only when explicitly requested
 *       via {@code --bundle-formats}. The pre-2026-05-21 default of {@code PDF + JSON + XML +
 *       PROTO} was inherited from a work-order prompt without independent justification and shipped
 *       duplicate content ; finding 2 of the bundle-cleanup work order narrowed the default to
 *       {@code PDF + PROTO} : canonical + human-readable, no unrequested copies.
 *   <li>{@code outputPath} — where to write the final {@code .zip}.
 *   <li>{@code carveDataDir} — RocksDB chain data directory ({@code envelopes/} + {@code anchors/}
 *       subdirs).
 *   <li>{@code signingKeyPath} — PKCS#8 PEM private-key file. Same key used for the manifest
 *       signature AND the embedded report attestation.
 *   <li>{@code tsaAnchorStoreDir} — optional, mirrors the existing {@code coverage-report
 *       --tsa-anchor-store-dir} flag (RICH_REPORTS Phase 6.1).
 * </ul>
 */
public record BundleSpec(
        ReportType reportType,
        long fromHlc,
        long toHlc,
        PrivacyMode privacyMode,
        int sampleSize,
        String samplingStrategy,
        Set<BundleFormat> formats,
        Path outputPath,
        Path carveDataDir,
        Path signingKeyPath,
        String producerId,
        Path tsaAnchorStoreDir) {

    public BundleSpec {
        Objects.requireNonNull(reportType, "reportType");
        Objects.requireNonNull(privacyMode, "privacyMode");
        Objects.requireNonNull(samplingStrategy, "samplingStrategy");
        Objects.requireNonNull(outputPath, "outputPath");
        Objects.requireNonNull(carveDataDir, "carveDataDir");
        Objects.requireNonNull(signingKeyPath, "signingKeyPath");
        Objects.requireNonNull(producerId, "producerId");
        // formats may be null → default below
        formats = formats == null || formats.isEmpty() ? defaultFormats() : Set.copyOf(formats);
    }

    public static Set<BundleFormat> defaultFormats() {
        // SHIPPED 2026-05-21 — finding 2 of the bundle-cleanup work order : narrowed
        // from {PDF, JSON, XML, PROTO} to {PDF, PROTO}. PROTO is the canonical signed
        // record (load-bearing for forensic verification) ; PDF is the human-readable
        // presentation. JSON / XML are alternative parser surfaces over the same
        // content — operators that need them opt in via `--bundle-formats pdf,json,xml`.
        return EnumSet.of(BundleFormat.PDF, BundleFormat.PROTO);
    }

    /** Which v0.4 report command produced this bundle. */
    public enum ReportType {
        /** AI evidence coverage (formerly "Article 12 coverage"). */
        COVERAGE,
        /** AI decision audit (formerly "Annex IV supplement"). */
        DECISION_AUDIT
    }

    /** Rendered formats that can be included inside the bundle. */
    public enum BundleFormat {
        PDF,
        JSON,
        XML,
        HTML,
        MARKDOWN,
        /** Canonical proto-binary — always included as the machine-readable record. */
        PROTO
    }
}
