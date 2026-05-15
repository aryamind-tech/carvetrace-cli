/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.reconcile.report;

import com.google.protobuf.ByteString;
import io.carvetrace.cli.reconcile.ReconcileOptions;
import io.carvetrace.cli.reconcile.ReconcileReport;
import io.carvetrace.protocol.report.proto.Anomaly;
import io.carvetrace.protocol.report.proto.Article12Coverage;
import io.carvetrace.protocol.report.proto.CanonicalReport;
import io.carvetrace.protocol.report.proto.FieldDiff;
import io.carvetrace.protocol.report.proto.Methodology;
import io.carvetrace.verify.report.CanonicalReportBuilder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Maps the cli-side {@link ReconcileReport} (Java record) onto the protocol-side
 * {@link CanonicalReport} proto so the rendering layer in {@code carvetrace-verify} can sign
 * and embed it. Lives in cli because cli is the only caller that holds a {@link ReconcileReport}.
 *
 * <p>v0.1.1 mapping :
 *
 * <ul>
 *   <li>Verdict — exit code 0/1/2 → VERIFIED / PASSED_WITH_GAPS / TAMPERING_DETECTED.
 *   <li>Period — empty for v0.1.1 (period filtering was added in Phase 1.2 but the
 *       ComparisonEngine doesn't yet record the actual HLC bounds it observed). Defaults to 0/0.
 *   <li>Anomalies — Tampering, Missing-proof, Extra-in-ctp, Time-anomaly all map onto the
 *       proto Anomaly with the correct Type. Merkle inclusion proof bytes are NOT populated
 *       in this adapter — that's Phase 3.x for spotlight ; per-anomaly Merkle proofs in the
 *       reconcile path are deferred to v0.2.
 *   <li>Article 12 mapping — left UNSPECIFIED in v0.1.1 since the cli reconcile doesn't yet
 *       know the per-sub-article evidence quality. Phase 7.x's sample-ai-inference app will
 *       populate this from the events it produced. v0.1.1 reconcile carries the field but
 *       leaves it UNSPECIFIED.
 *   <li>Methodology — copied from the reconcile options.
 *   <li>chain_root + producer_key_fingerprint — supplied by the caller (operator-side
 *       signing key fingerprint, since v0.1.1 reconcile signs at the operator level).
 *   <li>TSA anchors — empty for v0.1.1 ; Phase 4.3 wires automatic TSA inclusion.
 * </ul>
 */
public final class CanonicalReportFromReconcileAdapter {

    private CanonicalReportFromReconcileAdapter() {}

    public static CanonicalReport adapt(
            ReconcileReport src,
            ReconcileOptions options,
            byte[] chainRoot,
            byte[] producerKeyFingerprint,
            long generatedAtHlc) {

        CanonicalReport.Verdict verdict = switch (src.exitCode()) {
            case 0 -> CanonicalReport.Verdict.VERIFIED;
            case 1 -> CanonicalReport.Verdict.PASSED_WITH_GAPS;
            case 2 -> CanonicalReport.Verdict.TAMPERING_DETECTED;
            default -> CanonicalReport.Verdict.VERDICT_UNSPECIFIED;
        };

        List<Anomaly> anomalies = new ArrayList<>();
        for (ReconcileReport.TamperingEntry t : src.tamperingDetected()) {
            anomalies.add(Anomaly.newBuilder()
                    .setType(Anomaly.Type.TAMPERING)
                    .setTxId(t.txId())
                    .addFieldDiffs(FieldDiff.newBuilder()
                            .setFieldName(t.column())
                            .setCarveValue(safe(t.ctpValue()))
                            .setSourceValue(safe(t.sourceValue()))
                            .setIsPiiField(t.piiField())
                            .build())
                    .build());
        }
        for (ReconcileReport.MissingProofEntry m : src.missingProof()) {
            anomalies.add(Anomaly.newBuilder()
                    .setType(Anomaly.Type.MISSING_PROOF)
                    .setTxId(m.txId())
                    .setSourceRowJson(m.sourceData() == null ? "" : m.sourceData().toString())
                    .build());
        }
        for (ReconcileReport.ExtraInCtpEntry e : src.extraInCtp()) {
            anomalies.add(Anomaly.newBuilder()
                    .setType(Anomaly.Type.EXTRA_IN_CTP)
                    .setTxId(e.txId())
                    .setCarvePayload(ByteString.copyFromUtf8(
                            e.ctpPayload() == null ? "" : e.ctpPayload().toString()))
                    .build());
        }
        for (ReconcileReport.TimeAnomalyEntry ta : src.timeAnomalies()) {
            anomalies.add(Anomaly.newBuilder()
                    .setType(Anomaly.Type.TIME_ANOMALY)
                    .setTxId(ta.txId())
                    .setTimeDiffMs(ta.deltaMillis())
                    .build());
        }

        Methodology methodology = Methodology.newBuilder()
                .addAllComparedColumns(options.compareColumns())
                .addAllPiiColumns(options.piiColumns())
                .setPiiKeyId(options.piiKeyEnv().orElse(""))
                .setTimeToleranceMs(options.timeTolerance().toMillis())
                .build();

        return new CanonicalReportBuilder()
                .generatedAtHlc(generatedAtHlc)
                .verdict(verdict)
                .carveDataSource(src.ctpFile() == null ? "" : src.ctpFile())
                .externalSource(src.source().connection() == null ? "" : src.source().connection())
                .sourceType(src.source().type() == null ? "" : src.source().type())
                .counts(src.summary().eventsInCtp(),
                        src.summary().rowsInSource(),
                        src.summary().matched())
                .anomalies(anomalies)
                .article12Mapping(Article12Coverage.getDefaultInstance())
                .methodology(methodology)
                .chainRoot(chainRoot)
                .producerKeyFingerprint(producerKeyFingerprint)
                .build();
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }

    @SuppressWarnings("unused")
    private static byte[] utf8(String s) {
        return s == null ? new byte[0] : s.getBytes(StandardCharsets.UTF_8);
    }
}
