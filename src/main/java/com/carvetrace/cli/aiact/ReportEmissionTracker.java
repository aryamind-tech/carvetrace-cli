/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.protocol.lifecycle.proto.ReportEmittedEvent;
import com.carvetrace.protocol.producer.WriteResult;
import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
import com.google.protobuf.ByteString;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

/**
 * CARVETRACE.UI.PROD_GRADE_ESSENTIAL Phase 1 emission hook — appends a {@link ReportEmittedEvent}
 * to the chain after a report subcommand has written its rendered artefact to disk.
 *
 * <p>Opens a short-lived primary-mode RocksDB writer at {@code carve-data}, writes one event, and
 * closes. <strong>The application's live producer must be idle</strong> (RocksDB does not allow
 * concurrent primary writers). Operators opt-in via {@code --track-emission} on the report
 * subcommands ; when the flag is off, no chain trace is emitted (default to off for safety).
 */
public final class ReportEmissionTracker {

    private ReportEmissionTracker() {}

    /**
     * Emit a {@link ReportEmittedEvent} to the chain.
     *
     * @return the produced event hash, or {@link EventHash#ZERO} on failure (caller decides whether
     *     to log a warning).
     */
    public static EventHash emit(
            Path carveData,
            Path signingKeyPem,
            String producerId,
            int shardId,
            String reportType,
            byte[] reportCanonicalHash,
            Path reportPath,
            String reportFormat,
            long rangeFromHlc,
            long rangeToHlc,
            String operatorPseudonym,
            boolean tsaAnchored,
            long reportSizeBytes)
            throws IOException {
        ReportEmittedEvent event =
                ReportEmittedEvent.newBuilder()
                        .setEmittedAtHlc(System.currentTimeMillis())
                        .setReportType(reportType == null ? "" : reportType)
                        .setReportCanonicalHash(
                                ByteString.copyFrom(
                                        reportCanonicalHash == null
                                                ? new byte[0]
                                                : reportCanonicalHash))
                        .setReportFilesystemPath(reportPath == null ? "" : reportPath.toString())
                        .setReportFormat(reportFormat == null ? "" : reportFormat)
                        .setRangeFromHlc(rangeFromHlc)
                        .setRangeToHlc(rangeToHlc)
                        .setGeneratedByOperatorPseudonym(
                                operatorPseudonym == null ? "" : operatorPseudonym)
                        .setTsaAnchored(tsaAnchored)
                        .setReportSizeBytes(reportSizeBytes)
                        .build();
        try (RocksDbProducerContext ctx =
                AiActWriteSupport.openWriter(producerId, shardId, carveData, signingKeyPem)) {
            WriteResult result =
                    ctx.writeEvent(
                            event.toByteArray(),
                            "lifecycle.report.emitted",
                            LifecycleSchemaHashes.REPORT_EMITTED,
                            List.of());
            return result.eventHash();
        }
    }
}
