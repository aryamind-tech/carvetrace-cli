/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.tamper;

import com.carvetrace.cli.reconcile.report.CanonicalReportFromReconcileAdapter;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.protocol.tamper.proto.TamperReport;
import com.carvetrace.protocol.tamper.proto.TamperType;
import com.carvetrace.verify.tamper.TamperReportSigner;
import com.carvetrace.verify.tamper.TamperWindowCalculator;
import com.google.protobuf.ByteString;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Objects;

/**
 * USER.REPORT.UPGRADE.V2 D3 — shared emission logic for signed TamperReport files.
 *
 * <p>Extracted from {@link TamperReportCommand} so {@link com.carvetrace.cli.report.ReportCommand}
 * can call it directly when its RocksDB iteration surfaces a chain-link divergence, producing a
 * sibling .tamp file alongside the main report.
 */
public final class TamperReportEmitter {

    private TamperReportEmitter() {}

    /** Inputs gathered by the caller during its chain walk. */
    public record Divergence(
            TamperType type,
            long firstDivergenceSeq,
            byte[] firstDivergenceEventHash,
            byte[] expectedParentHash,
            byte[] actualParentHash,
            String reason,
            String axisAttribution,
            long divergenceHlc,
            long eventsChecked,
            long checkDurationMs) {}

    /**
     * Build, sign, and write a TamperReport to {@code output} as proto-binary bytes.
     *
     * @param producerId business id (e.g. "acme-payments")
     * @param producerDisplayName human-readable producer name
     * @param producerShardId shard within the producer
     * @param producerKeyFingerprint 32-byte SHA-256 of the producer SPKI DER
     * @param carveDataSource descriptor of the carve-data dir
     * @param producerPrivateKey ECDSA P-256 private key used to sign
     * @param tsaAnchorsDir optional dir of .tsaa files for window calculation
     * @param divergence the detection finding
     * @param output absolute path where the .tamp file is written
     */
    public static TamperReport emit(
            String producerId,
            String producerDisplayName,
            int producerShardId,
            byte[] producerKeyFingerprint,
            String carveDataSource,
            PrivateKey producerPrivateKey,
            Path tsaAnchorsDir,
            Divergence divergence,
            Path output)
            throws IOException, GeneralSecurityException {
        Objects.requireNonNull(divergence, "divergence");
        Objects.requireNonNull(output, "output");

        List<TsaAnchor> anchors =
                tsaAnchorsDir != null
                        ? CanonicalReportFromReconcileAdapter.loadAnchorsFromDir(tsaAnchorsDir)
                        : List.of();
        TamperWindowCalculator.Window window =
                TamperWindowCalculator.compute(anchors, divergence.divergenceHlc());

        long generatedAtHlc = System.currentTimeMillis();
        TamperReport.Builder b =
                TamperReport.newBuilder()
                        .setSchemaVersion("carvetrace.tamper-report.v1")
                        .setGeneratedAtHlc(generatedAtHlc)
                        .setGeneratedAtUtc(toUtc(generatedAtHlc))
                        .setProducerId(producerId == null ? "" : producerId)
                        .setProducerDisplayName(
                                producerDisplayName == null ? "" : producerDisplayName)
                        .setProducerShardId(producerShardId)
                        .setProducerKeyFingerprint(ByteString.copyFrom(producerKeyFingerprint))
                        .setCarveDataSource(carveDataSource == null ? "" : carveDataSource)
                        .setType(divergence.type())
                        .setFirstDivergenceSeq(divergence.firstDivergenceSeq())
                        .setFirstDivergenceEventHash(
                                ByteString.copyFrom(divergence.firstDivergenceEventHash()))
                        .setExpectedParentHash(ByteString.copyFrom(divergence.expectedParentHash()))
                        .setActualParentHash(ByteString.copyFrom(divergence.actualParentHash()))
                        .setDivergenceReason(divergence.reason())
                        .setAxisAttribution(divergence.axisAttribution())
                        .setEventsChecked(divergence.eventsChecked())
                        .setCheckDurationMs(divergence.checkDurationMs())
                        .setDetectionWindowUtc(window.windowText());
        window.preDivergenceAnchor().ifPresent(b::setPreDivergenceAnchor);
        window.postDivergenceAnchor().ifPresent(b::setPostDivergenceAnchor);

        TamperReport unsigned = b.build();
        Attestation att =
                TamperReportSigner.sign(unsigned, producerPrivateKey, producerKeyFingerprint);
        TamperReport signed = unsigned.toBuilder().setAttestation(att).build();
        Files.write(output, signed.toByteArray());
        return signed;
    }

    private static String toUtc(long hlcMillis) {
        return DateTimeFormatter.ISO_INSTANT.format(Instant.ofEpochMilli(hlcMillis));
    }
}
