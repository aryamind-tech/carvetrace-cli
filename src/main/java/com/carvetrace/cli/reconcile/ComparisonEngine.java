/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile;

import com.carvetrace.cli.reconcile.ctp.CtpReader;
import com.carvetrace.cli.reconcile.ctp.CtpRecord;
import com.carvetrace.cli.reconcile.source.SourceAdapter;
import com.carvetrace.cli.reconcile.source.SourceRecord;
import com.carvetrace.sdk.pii.Pseudonymizer;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Core comparison engine. Diffs a .ctp file against an external source-of-truth and produces a
 * {@link ReconcileReport}.
 *
 * <p>Algorithm (v0.1 in-memory index):
 *
 * <ol>
 *   <li>Build a {@code Map<String, SourceRecord>} from the source adapter
 *   <li>Iterate the .ctp records:
 *       <ul>
 *         <li>If no matching source record → record into {@code extra_in_ctp}
 *         <li>Else compare each {@code compareColumn} field-by-field (using {@link ValueComparator}
 *             for type-aware equivalence)
 *         <li>For PII columns: re-pseudonymize the source value and compare against the .ctp
 *             pseudonym
 *         <li>For time column: check {@code |hlc - source_timestamp| <= timeTolerance}
 *       </ul>
 *   <li>Source records not visited → {@code missing_proof}
 * </ol>
 *
 * <p>Verdict logic:
 *
 * <ul>
 *   <li>tampering_count > 0 → {@link ReconcileResult.Tampered} (exit 2)
 *   <li>missing_proof_count + extra_in_ctp_count + time_anomalies_count > 0 → {@link
 *       ReconcileResult.PassedWithGaps} (exit 1)
 *   <li>else → {@link ReconcileResult.Passed} (exit 0)
 * </ul>
 */
public final class ComparisonEngine {

    private final ReconcileOptions options;
    private final Optional<Pseudonymizer> pseudonymizer;
    private final boolean piiWarningEmitted;

    public ComparisonEngine(ReconcileOptions options, Optional<Pseudonymizer> pseudonymizer) {
        this.options = Objects.requireNonNull(options, "options");
        this.pseudonymizer = Objects.requireNonNull(pseudonymizer, "pseudonymizer");
        this.piiWarningEmitted = options.hasPiiColumns() && pseudonymizer.isEmpty();
    }

    /** Convenience for the v0.1 .ctp path — delegates to the iterator-based form. */
    public ReconcileReport reconcile(CtpReader ctpReader, SourceAdapter source) {
        return reconcile(ctpReader.records(), source);
    }

    /**
     * Iterator-based reconcile : compare {@link CtpRecord}s from any source (v0.1 JSON .ctp via
     * {@link CtpReader}, or v0.1.1 RocksDB envelope log via {@code RocksDbCarveDataReader}) against
     * an external source-of-truth.
     */
    public ReconcileReport reconcile(Iterator<CtpRecord> iter, SourceAdapter source) {
        // 1. Index source records by txId
        Map<String, SourceRecord> sourceIndex = new HashMap<>();
        source.records().forEachRemaining(r -> sourceIndex.put(r.txId(), r));
        Set<String> sourceVisited = new HashSet<>();

        // 2. Iterate carve-side + diff
        int ctpCount = 0;
        List<ReconcileReport.ExtraInCtpEntry> extras = new ArrayList<>();
        List<ReconcileReport.TamperingEntry> tampering = new ArrayList<>();
        List<ReconcileReport.TimeAnomalyEntry> timeAnomalies = new ArrayList<>();
        while (iter.hasNext()) {
            CtpRecord ctp = iter.next();
            ctpCount++;
            SourceRecord src = sourceIndex.get(ctp.txId());
            if (src == null) {
                extras.add(
                        new ReconcileReport.ExtraInCtpEntry(ctp.txId(), ctp.payload(), ctp.hlc()));
                continue;
            }
            sourceVisited.add(ctp.txId());

            // Compare each configured column
            for (String col : options.compareColumns()) {
                String key = col.toLowerCase();
                Object ctpVal = ctp.payload().get(key);
                Object srcVal = src.values().get(key);
                if (!ValueComparator.equivalent(ctpVal, srcVal)) {
                    tampering.add(
                            new ReconcileReport.TamperingEntry(
                                    ctp.txId(),
                                    col,
                                    String.valueOf(ctpVal),
                                    String.valueOf(srcVal),
                                    false));
                }
            }

            // PII columns: re-pseudonymize source value
            if (pseudonymizer.isPresent()) {
                Pseudonymizer p = pseudonymizer.get();
                for (String col : options.piiColumns()) {
                    String key = col.toLowerCase();
                    Object ctpVal = ctp.payload().get(key);
                    Object srcVal = src.values().get(key);
                    if (srcVal == null) {
                        if (ctpVal != null) {
                            tampering.add(
                                    new ReconcileReport.TamperingEntry(
                                            ctp.txId(),
                                            col,
                                            String.valueOf(ctpVal),
                                            "<null>",
                                            true));
                        }
                        continue;
                    }
                    String pseudonym = p.pseudonymize(col, String.valueOf(srcVal));
                    if (!Objects.equals(String.valueOf(ctpVal), pseudonym)) {
                        // Report the PSEUDONYMS not the raw values
                        tampering.add(
                                new ReconcileReport.TamperingEntry(
                                        ctp.txId(), col, String.valueOf(ctpVal), pseudonym, true));
                    }
                }
            }

            // Time anomaly: HLC vs source timestamp
            if (src.timestamp().isPresent()) {
                long delta =
                        Math.abs(ctp.hlc().toEpochMilli() - src.timestamp().get().toEpochMilli());
                if (delta > options.timeTolerance().toMillis()) {
                    timeAnomalies.add(
                            new ReconcileReport.TimeAnomalyEntry(
                                    ctp.txId(), ctp.hlc(), src.timestamp().get(), delta));
                }
            }
        }

        // 3. Source records not visited → missing_proof
        List<ReconcileReport.MissingProofEntry> missing = new ArrayList<>();
        for (Map.Entry<String, SourceRecord> e : sourceIndex.entrySet()) {
            if (!sourceVisited.contains(e.getKey())) {
                Map<String, Object> data = new LinkedHashMap<>(e.getValue().values());
                missing.add(new ReconcileReport.MissingProofEntry(e.getKey(), data));
            }
        }

        // 4. Build summary + verdict
        int missingCount = missing.size();
        int extraCount = extras.size();
        int tamperCount = tampering.size();
        int timeCount = timeAnomalies.size();
        int matched = ctpCount - extraCount;
        String piiVerification;
        if (!options.hasPiiColumns()) piiVerification = "not_applicable";
        else if (piiWarningEmitted) piiVerification = "skipped_no_keystore";
        else piiVerification = "completed";

        ReconcileReport.Summary summary =
                new ReconcileReport.Summary(
                        ctpCount,
                        sourceIndex.size(),
                        matched,
                        missingCount,
                        extraCount,
                        tamperCount,
                        timeCount,
                        piiVerification);

        ReconcileResult result;
        if (tamperCount > 0) result = new ReconcileResult.Tampered(tamperCount);
        else if (missingCount + extraCount + timeCount > 0) {
            result = new ReconcileResult.PassedWithGaps(missingCount + extraCount + timeCount);
        } else {
            result = new ReconcileResult.Passed();
        }

        // ctpFile field of the report holds whichever carve-side source is in use (v0.1
        // .ctp file path OR v0.1.1 carve-data dir path).
        String carveSource =
                options.ctpFile()
                        .map(java.nio.file.Path::toString)
                        .or(() -> options.carveData().map(java.nio.file.Path::toString))
                        .orElse("<unspecified>");
        return new ReconcileReport(
                "0.1.0",
                Instant.now(),
                carveSource,
                new ReconcileReport.SourceDescriptor(
                        options.sourceType(), options.source(), options.table().orElse("")),
                summary,
                missing,
                extras,
                tampering,
                timeAnomalies,
                result.verdict(),
                result.exitCode());
    }

    /** Type-aware value equivalence for compare-column matching. */
    static final class ValueComparator {
        static boolean equivalent(Object a, Object b) {
            if (Objects.equals(a, b)) return true;
            if (a == null || b == null) return false;
            // Numeric equivalence: BigDecimal handles all number widening
            if (a instanceof Number || b instanceof Number) {
                BigDecimal da = toBigDecimal(a);
                BigDecimal db = toBigDecimal(b);
                if (da != null && db != null) {
                    return da.compareTo(db) == 0;
                }
            }
            // String fallback: trim + case-insensitive numeric? No — stay strict on strings.
            return false;
        }

        private static BigDecimal toBigDecimal(Object o) {
            if (o instanceof BigDecimal bd) return bd;
            if (o instanceof Number n) return new BigDecimal(n.toString());
            if (o instanceof String s) {
                try {
                    return new BigDecimal(s);
                } catch (NumberFormatException e) {
                    return null;
                }
            }
            return null;
        }
    }
}
