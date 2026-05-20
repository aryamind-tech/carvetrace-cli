/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.bundle;

import java.security.PrivateKey;
import java.util.List;
import java.util.Map;

/**
 * CARVETRACE.V04.BUNDLE_EXPORT Phase 4a — SPI : per-report-type rendering inside the bundle.
 *
 * <p>One implementation per {@link BundleSpec.ReportType} (coverage / decision-audit). Each
 * implementation owns the chain walk + report signing + multi-format rendering. The {@link
 * BundleBuilder} consumes the result and assembles the ZIP, manifest, signatures.
 */
public interface ReportBundlePopulator {

    PopulatedReport populate(BundleSpec spec, PrivateKey privateKey, byte[] fingerprint)
            throws Exception;

    /**
     * Output of one chain walk + multi-format render.
     *
     * @param formats map of {@link BundleSpec.BundleFormat} → rendered bytes. May omit formats the
     *     report type doesn't currently support (e.g. HTML — RICH_REPORTS Phase 4 supports it but
     *     defaults skip it).
     * @param generatedAtUtc ISO-8601 UTC ; recorded in manifest + report.
     * @param generatedAtHlc HLC epoch-millis ; same value, different representation.
     * @param periodFromUtc / periodToUtc ISO-8601 UTC strings for the manifest's period block.
     * @param frameworkMappings labels for the manifest's {@code framework_mappings_present}.
     */
    record PopulatedReport(
            Map<BundleSpec.BundleFormat, byte[]> formats,
            String generatedAtUtc,
            long generatedAtHlc,
            String periodFromUtc,
            String periodToUtc,
            List<String> frameworkMappings) {}
}
