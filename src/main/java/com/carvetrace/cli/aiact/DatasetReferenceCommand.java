/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.protocol.ai.proto.DatasetReferenceEvent;
import com.carvetrace.protocol.producer.WriteResult;
import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
import com.carvetrace.sdk.aiact.AiActEvents;
import com.google.protobuf.ByteString;
import java.io.PrintWriter;
import java.nio.file.Path;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace dataset-reference} — emit a signed {@link DatasetReferenceEvent} for AI Act
 * Annex IV §2 (Data Governance).
 */
@Command(
        name = "dataset-reference",
        description = "Emit a signed DatasetReferenceEvent for AI Act Annex IV data lineage.",
        mixinStandardHelpOptions = true)
public final class DatasetReferenceCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(names = "--carve-data", required = true)
    Path carveData;

    @Option(names = "--producer-id", defaultValue = "default")
    String producerId;

    @Option(names = "--shard-id", defaultValue = "0")
    int shardId;

    @Option(names = "--signing-key", required = true)
    Path signingKey;

    @Option(names = "--dataset-id", required = true)
    String datasetId;

    @Option(names = "--version", defaultValue = "", description = "Semantic version or YYYY-MM-DD")
    String version;

    @Option(
            names = "--hash",
            required = true,
            description = "Hex SHA-256 of the dataset (or its manifest).")
    String datasetHash;

    @Option(
            names = "--role",
            required = true,
            description = "TRAINING | VALIDATION | TEST | PRODUCTION_INPUT | FINE_TUNING")
    String role;

    @Option(names = "--description", defaultValue = "")
    String description;

    @Option(
            names = "--source-provenance",
            defaultValue = "internal",
            description = "internal | external_vendor:<name> | public:<URL>")
    String sourceProvenance;

    @Option(names = "--record-count", defaultValue = "0")
    long recordCount;

    @Option(
            names = "--format",
            defaultValue = "",
            description = "csv | parquet | jsonl | tfrecord | other")
    String format;

    @Option(names = "--personal-data", description = "Flag : dataset contains personal data.")
    boolean containsPersonalData;

    @Option(names = "--personal-data-categories", defaultValue = "")
    String personalDataCategories;

    @Option(names = "--anonymization-method", defaultValue = "")
    String anonymizationMethod;

    @Option(names = "--licensing-terms", defaultValue = "")
    String licensingTerms;

    @Option(
            names = "--gdpr-basis",
            defaultValue = "",
            description = "GDPR Article 6 basis if applicable, e.g. 6(1)(b)-contract")
    String gdprBasis;

    @Override
    public Integer call() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();
        try {
            byte[] hashBytes = AiActWriteSupport.hexDecode(datasetHash);
            if (hashBytes.length != 32) {
                err.println(
                        "--hash must decode to exactly 32 bytes (got " + hashBytes.length + ")");
                return 3;
            }
            long now = System.currentTimeMillis();
            DatasetReferenceEvent event =
                    DatasetReferenceEvent.newBuilder()
                            .setDatasetId(datasetId)
                            .setDatasetVersion(version)
                            .setDatasetHash(ByteString.copyFrom(hashBytes))
                            .setDatasetRole(role)
                            .setDatasetDescription(description)
                            .setSourceProvenance(sourceProvenance)
                            .setRecordCount(recordCount)
                            .setFormat(format)
                            .setContainsPersonalData(containsPersonalData)
                            .setPersonalDataCategories(personalDataCategories)
                            .setAnonymizationMethod(anonymizationMethod)
                            .setAcquiredAtHlc(now)
                            .setRetiredAtHlc(0L)
                            .setLicensingTerms(licensingTerms)
                            .setDataSubjectRightsBasis(gdprBasis)
                            .build();
            try (RocksDbProducerContext ctx =
                    AiActWriteSupport.openWriter(producerId, shardId, carveData, signingKey)) {
                WriteResult result = AiActEvents.writeDatasetReference(ctx, event);
                out.println("DatasetReferenceEvent written : hash=" + result.eventHash().toHex());
                return 0;
            }
        } catch (Exception e) {
            err.println("dataset-reference failed: " + e.getMessage());
            return 3;
        }
    }
}
