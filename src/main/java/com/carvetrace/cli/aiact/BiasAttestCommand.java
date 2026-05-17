/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.protocol.ai.proto.BiasMonitoringEvent;
import com.carvetrace.protocol.ai.proto.FairnessMetric;
import com.carvetrace.protocol.producer.WriteResult;
import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
import com.carvetrace.sdk.aiact.AiActEvents;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.protobuf.ByteString;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace bias-attest} — emit a signed {@link BiasMonitoringEvent} carrying
 * customer-computed fairness metrics.
 *
 * <p>CarveTrace ATTESTS the metric values verbatim. CarveTrace does NOT compute fairness metrics.
 * The {@code --metrics-file} argument points at a JSON file the customer produced with their own
 * fairness tooling (fairlearn, aif360, custom).
 */
@Command(
        name = "bias-attest",
        description =
                "Attest customer-computed fairness metrics as a signed BiasMonitoringEvent."
                        + " CarveTrace records the values verbatim ; CarveTrace does NOT"
                        + " compute fairness metrics.",
        mixinStandardHelpOptions = true)
public final class BiasAttestCommand implements Callable<Integer> {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(names = "--carve-data", required = true)
    Path carveData;

    @Option(names = "--producer-id", defaultValue = "default")
    String producerId;

    @Option(names = "--shard-id", defaultValue = "0")
    int shardId;

    @Option(names = "--signing-key", required = true)
    Path signingKey;

    @Option(names = "--model-id", required = true)
    String modelId;

    @Option(names = "--model-version", required = true)
    String modelVersion;

    @Option(
            names = "--model-version-hash",
            required = true,
            description = "Hex SHA-256 (32 bytes) of the model artefact under attestation.")
    String modelVersionHash;

    @Option(names = "--period-from", required = true, description = "ISO-8601 instant")
    String periodFrom;

    @Option(names = "--period-to", required = true, description = "ISO-8601 instant")
    String periodTo;

    @Option(
            names = "--metrics-file",
            required = true,
            description =
                    "Path to a JSON file containing an array of FairnessMetric objects."
                            + " Schema : [{metric_name, protected_attribute, subgroup_a,"
                            + " subgroup_b, value, threshold, within_threshold}, ...]")
    Path metricsFile;

    @Option(
            names = "--report-hash",
            required = true,
            description = "Hex SHA-256 of the full bias report (PDF / JSON / other).")
    String reportHash;

    @Option(
            names = "--report-location",
            defaultValue = "",
            description = "URL / S3 URI / internal artefact ID pointing at the full report.")
    String reportLocation;

    @Option(
            names = "--action",
            defaultValue = "NONE",
            description = "NONE | MODEL_RETRAIN | MODEL_WITHDRAW | PARAMETER_ADJUST")
    String action;

    @Option(names = "--action-rationale", defaultValue = "")
    String actionRationale;

    @Option(names = "--computed-by-team", defaultValue = "")
    String computedByTeam;

    @Option(
            names = "--computed-by-tool",
            defaultValue = "",
            description = "e.g. fairlearn-0.9, aif360-0.5")
    String computedByTool;

    @Override
    public Integer call() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();
        try {
            byte[] modelHash = AiActWriteSupport.hexDecode(modelVersionHash);
            byte[] reportHashBytes = AiActWriteSupport.hexDecode(reportHash);
            if (modelHash.length != 32) {
                err.println("--model-version-hash must decode to 32 bytes");
                return 3;
            }
            if (reportHashBytes.length != 32) {
                err.println("--report-hash must decode to 32 bytes");
                return 3;
            }
            long fromHlc = Instant.parse(periodFrom).toEpochMilli();
            long toHlc = Instant.parse(periodTo).toEpochMilli();

            List<FairnessMetric> metrics = parseMetricsFile(metricsFile);
            if (metrics.isEmpty()) {
                err.println(
                        "--metrics-file is empty or has no recognisable FairnessMetric"
                                + " entries");
                return 3;
            }

            BiasMonitoringEvent.Builder b =
                    BiasMonitoringEvent.newBuilder()
                            .setModelId(modelId)
                            .setModelVersion(modelVersion)
                            .setModelVersionHash(ByteString.copyFrom(modelHash))
                            .setMonitoringPeriodFromHlc(fromHlc)
                            .setMonitoringPeriodToHlc(toHlc)
                            .setFullReportHash(ByteString.copyFrom(reportHashBytes))
                            .setFullReportLocation(reportLocation)
                            .setActionTaken(action)
                            .setActionRationale(actionRationale)
                            .setComputedByTeam(computedByTeam)
                            .setComputedByTool(computedByTool);
            for (FairnessMetric m : metrics) b.addMetrics(m);

            try (RocksDbProducerContext ctx =
                    AiActWriteSupport.openWriter(producerId, shardId, carveData, signingKey)) {
                WriteResult result = AiActEvents.writeBiasMonitoring(ctx, b.build(), List.of());
                out.println(
                        "BiasMonitoringEvent written : "
                                + metrics.size()
                                + " metrics attested ; hash="
                                + result.eventHash().toHex());
                return 0;
            }
        } catch (Exception e) {
            err.println("bias-attest failed: " + e.getMessage());
            return 3;
        }
    }

    /** Parse a JSON file of FairnessMetric entries — minimal schema, error-tolerant. */
    static List<FairnessMetric> parseMetricsFile(Path file) throws Exception {
        JsonNode root = MAPPER.readTree(Files.readAllBytes(file));
        if (!root.isArray()) {
            throw new IllegalArgumentException("--metrics-file must contain a JSON array");
        }
        List<FairnessMetric> out = new java.util.ArrayList<>();
        for (JsonNode n : root) {
            if (!n.isObject()) continue;
            FairnessMetric.Builder mb = FairnessMetric.newBuilder();
            if (n.hasNonNull("metric_name")) mb.setMetricName(n.get("metric_name").asText());
            if (n.hasNonNull("protected_attribute"))
                mb.setProtectedAttribute(n.get("protected_attribute").asText());
            if (n.hasNonNull("subgroup_a")) mb.setSubgroupA(n.get("subgroup_a").asText());
            if (n.hasNonNull("subgroup_b")) mb.setSubgroupB(n.get("subgroup_b").asText());
            if (n.hasNonNull("value")) mb.setValue(n.get("value").asDouble());
            if (n.hasNonNull("threshold")) mb.setThreshold(n.get("threshold").asDouble());
            if (n.hasNonNull("within_threshold"))
                mb.setWithinThreshold(n.get("within_threshold").asBoolean());
            out.add(mb.build());
        }
        return out;
    }
}
