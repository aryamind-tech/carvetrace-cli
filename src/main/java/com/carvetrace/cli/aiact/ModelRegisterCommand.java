/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.protocol.evidence_ai.proto.ModelRegistrationEvent;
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
 * {@code carvetrace model-register} — emit a signed {@link ModelRegistrationEvent} to the
 * producer's chain. CARVETRACE.AI_ACT.PRIMITIVES Phase 1.D (renamed from the prompt's {@code model
 * register} to the project's single-word-subcommand convention).
 *
 * <p>The producer's live writer MUST be stopped before invoking — RocksDB does not support
 * concurrent primary writers. Operator gets a clear lock error otherwise.
 */
@Command(
        name = "model-register",
        description =
                "Emit a signed ModelRegistrationEvent for technical-documentation traceability."
                        + " CarveTrace attests the hashes ; CarveTrace does NOT compute"
                        + " fairness metrics.",
        mixinStandardHelpOptions = true)
public final class ModelRegisterCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(names = "--carve-data", required = true, description = "RocksDB data dir.")
    Path carveData;

    @Option(names = "--producer-id", defaultValue = "default")
    String producerId;

    @Option(names = "--shard-id", defaultValue = "0")
    int shardId;

    @Option(names = "--signing-key", required = true, description = "PKCS#8 PEM EC private key.")
    Path signingKey;

    @Option(names = "--model-id", required = true)
    String modelId;

    @Option(names = "--version", required = true, description = "Model semantic version.")
    String version;

    @Option(
            names = "--version-hash",
            required = true,
            description = "Hex SHA-256 of the model artefact (32 bytes / 64 hex chars).")
    String versionHash;

    @Option(
            names = "--framework",
            defaultValue = "",
            description = "Framework identifier (pytorch | tensorflow | onnx | ...).")
    String framework;

    @Option(
            names = "--training-data-hash",
            defaultValue = "",
            description = "Hex SHA-256 of the training dataset (optional).")
    String trainingDataHash;

    @Option(
            names = "--validation-data-hash",
            defaultValue = "",
            description = "Hex SHA-256 of the validation dataset (optional).")
    String validationDataHash;

    @Option(
            names = "--fairness-metrics-hash",
            defaultValue = "",
            description = "Hex SHA-256 of the operator-computed fairness metrics report.")
    String fairnessMetricsHash;

    @Option(
            names = "--performance-metrics-hash",
            defaultValue = "",
            description = "Hex SHA-256 of the performance metrics report.")
    String performanceMetricsHash;

    @Option(
            names = "--domain",
            defaultValue = "other",
            description =
                    "AI Act Annex III domain : biometric | infrastructure | education |"
                            + " employment | essential_services | law_enforcement | migration |"
                            + " justice | other")
    String domain;

    @Option(
            names = "--status",
            defaultValue = "ACTIVE",
            description = "Lifecycle status : ACTIVE | DEPRECATED | WITHDRAWN")
    String status;

    @Option(
            names = "--operator-org-id",
            defaultValue = "",
            description = "Organization deploying the model.")
    String operatorOrgId;

    @Option(names = "--notes", defaultValue = "", description = "Free-text registration notes.")
    String notes;

    @Override
    public Integer call() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();
        try {
            byte[] versionHashBytes = AiActWriteSupport.hexDecode(versionHash);
            if (versionHashBytes.length != 32) {
                err.println(
                        "--version-hash must decode to exactly 32 bytes (got "
                                + versionHashBytes.length
                                + ")");
                return 3;
            }
            long now = System.currentTimeMillis();
            ModelRegistrationEvent.Builder b =
                    ModelRegistrationEvent.newBuilder()
                            .setModelId(modelId)
                            .setVersion(version)
                            .setModelHash(ByteString.copyFrom(versionHashBytes))
                            .setFramework(framework)
                            .setTrainingDatasetHash(
                                    ByteString.copyFrom(
                                            AiActWriteSupport.hexDecode(trainingDataHash)))
                            .setRegisteredAtHlc(now)
                            .setValidationDataHash(
                                    ByteString.copyFrom(
                                            AiActWriteSupport.hexDecode(validationDataHash)))
                            .setFairnessMetricsHash(
                                    ByteString.copyFrom(
                                            AiActWriteSupport.hexDecode(fairnessMetricsHash)))
                            .setPerformanceMetricsHash(
                                    ByteString.copyFrom(
                                            AiActWriteSupport.hexDecode(performanceMetricsHash)))
                            .setApplicableToDomain(domain)
                            .setRegistrationStatus(status)
                            .setEffectiveFromHlc(now)
                            .setEffectiveUntilHlc(0L)
                            .setOperatorOrgId(operatorOrgId)
                            .setRegistrationNotes(notes);
            try (RocksDbProducerContext ctx =
                    AiActWriteSupport.openWriter(producerId, shardId, carveData, signingKey)) {
                WriteResult result = AiActEvents.writeModelRegistration(ctx, b.build());
                out.println("ModelRegistrationEvent written : hash=" + result.eventHash().toHex());
                return 0;
            }
        } catch (Exception e) {
            err.println("model-register failed: " + e.getMessage());
            return 3;
        }
    }
}
