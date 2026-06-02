/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 *
 * This file is part of Carvetrace commercial software.
 * Use is governed by the proprietary license at the repository root
 * (see LICENSE file). Commercial license terms apply.
 */
package com.carvetrace.cli.index;

import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.sdk.adapter.rocksdb.IndexableFieldExtractor;
import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
import com.carvetrace.sdk.aiact.AiActIndexableFields;
import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.function.Function;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParentCommand;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace index} — offline maintenance of the payload-field side-index. Used when the
 * ingestion service's eager-startup backfill can't run (chain populated by an old build, crash
 * during a previous backfill, or new indexable field added to the catalog after events were
 * written).
 *
 * <p>{@code rebuild} subcommand re-walks the chain and re-applies the {@link
 * com.carvetrace.sdk.adapter.rocksdb.IndexableFieldExtractor} for every event. Idempotent at the
 * key-overwrite level — running twice yields the same idx: keys.
 *
 * <p><b>Lock requirement</b> : the eventLog primary write lock must be available. Stop the
 * ingestion service first ({@code pkill -f IngestionServiceApp}) before running rebuild ; the
 * subcommand opens a fresh {@link RocksDbProducerContext} which requires the LOCK file to be free.
 * Re-start the ingestion service after rebuild completes.
 */
@Command(
        name = "index",
        description =
                "Maintenance commands for the payload-field side-index (Phase D backlog item).",
        subcommands = {IndexCommand.Rebuild.class},
        mixinStandardHelpOptions = true)
public final class IndexCommand implements Runnable {

    @Spec CommandLine.Model.CommandSpec spec;

    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getOut());
    }

    @Command(
            name = "rebuild",
            description =
                    "Walk the producer's chain and re-populate the payload-field side-index"
                            + " using the built-in AI Act extractor (model_id, decision, action).",
            mixinStandardHelpOptions = true)
    public static final class Rebuild implements Callable<Integer> {

        @ParentCommand IndexCommand parent;

        @Option(
                names = "--carve-data",
                required = true,
                description = "Path to the producer's carve-data directory.")
        Path carveData;

        @Option(
                names = "--producer-id",
                description = "Producer identifier (default: default-producer).",
                defaultValue = "default-producer")
        String producerId;

        @Option(
                names = "--shard-id",
                description = "Shard identifier (default: 0).",
                defaultValue = "0")
        int shardId;

        @Override
        public Integer call() {
            PrintWriter out = parent.spec.commandLine().getOut();
            PrintWriter err = parent.spec.commandLine().getErr();
            // The rebuild path needs a writeable producer context (primary lock on events/). We
            // synthesise an ephemeral key pair — never used for signing because backfill ONLY
            // writes idx: keys, never new events. The key material is required by the
            // RocksDbProducerContext constructor for the (unused-in-this-flow) signer.
            KeyPair ephemeralKeyPair;
            try {
                KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
                g.initialize(new ECGenParameterSpec("secp256r1"));
                ephemeralKeyPair = g.generateKeyPair();
            } catch (Exception e) {
                err.println("error: failed to generate ephemeral keypair : " + e.getMessage());
                return 1;
            }
            long started = System.nanoTime();
            try (RocksDbProducerContext ctx =
                    new RocksDbProducerContext(producerId, shardId, carveData, ephemeralKeyPair)) {
                IndexableFieldExtractor extractor = new RebuildAiActExtractor();
                long indexed = ctx.backfillPayloadFieldIndex(extractor);
                long elapsedMs = (System.nanoTime() - started) / 1_000_000;
                out.println("carvetrace index rebuild");
                out.println("  carve-data: " + carveData);
                out.println("  producer-id: " + producerId);
                out.println("  shard-id: " + shardId);
                out.println("  indexed events: " + indexed);
                out.println("  elapsed: " + elapsedMs + "ms");
                out.println();
                out.println("  Index rebuild complete. Restart the ingestion service to resume");
                out.println("  normal operation.");
                return 0;
            } catch (IOException e) {
                String msg = e.getMessage() == null ? "" : e.getMessage();
                if (msg.contains("LOCK")) {
                    err.println(
                            "error: eventLog primary lock unavailable — stop the ingestion"
                                    + " service first (pkill -f IngestionServiceApp), then re-run.");
                } else {
                    err.println("error: rebuild failed : " + msg);
                }
                return 1;
            } catch (RuntimeException e) {
                err.println("error: " + e.getClass().getSimpleName() + ": " + e.getMessage());
                return 1;
            }
        }
    }

    /**
     * Inline rebuild-side extractor mirroring the ingestion service's {@code
     * AiActPayloadFieldExtractor}. Both reference {@link AiActIndexableFields} as the single source
     * of truth for which fields to index ; the per-schema decoder lives in two places by design —
     * the ingestion service can't import this class (different repo + scope), so the extraction
     * code is duplicated. Drift is contained because the field LIST comes from AiActIndexableFields
     * (shared) ; only the proto-getter wiring is local.
     */
    static final class RebuildAiActExtractor implements IndexableFieldExtractor {

        private static final Map<ByteString, Function<byte[], List<IndexEntry>>> EXTRACTORS =
                Map.of(
                        ByteString.copyFrom(LifecycleSchemaHashes.AI_INFERENCE),
                        RebuildAiActExtractor::extractAiInference,
                        ByteString.copyFrom(LifecycleSchemaHashes.HUMAN_OVERSIGHT),
                        RebuildAiActExtractor::extractHumanOversight);

        @Override
        public List<IndexEntry> extract(byte[] schemaHash, byte[] payload) {
            if (schemaHash == null || schemaHash.length != 32 || payload == null) {
                return List.of();
            }
            Function<byte[], List<IndexEntry>> fn = EXTRACTORS.get(ByteString.copyFrom(schemaHash));
            if (fn == null) return List.of();
            return fn.apply(payload);
        }

        private static List<IndexEntry> extractAiInference(byte[] payload) {
            try {
                AiInferenceEvent ev = AiInferenceEvent.parseFrom(payload);
                AiActIndexableFields.Schema schema =
                        AiActIndexableFields.bySchemaHash(LifecycleSchemaHashes.AI_INFERENCE);
                if (schema == null) return List.of();
                List<IndexEntry> out = new ArrayList<>();
                for (AiActIndexableFields.Field field : schema.fields()) {
                    switch (field.name()) {
                        case "model_id" -> out.add(new IndexEntry("model_id", ev.getModelId()));
                        case "decision" -> out.add(new IndexEntry("decision", ev.getDecision()));
                        case "input_blob_hash" -> {
                            // Index only when populated (32 bytes) — empty default would create a
                            // zero-key collision across all opaque-mode events.
                            if (ev.getInputBlobHash().size() == 32) {
                                out.add(
                                        new IndexEntry(
                                                "input_blob_hash",
                                                java.util.HexFormat.of()
                                                        .formatHex(
                                                                ev.getInputBlobHash()
                                                                        .toByteArray())));
                            }
                        }
                        case "output_blob_hash" -> {
                            if (ev.getOutputBlobHash().size() == 32) {
                                out.add(
                                        new IndexEntry(
                                                "output_blob_hash",
                                                java.util.HexFormat.of()
                                                        .formatHex(
                                                                ev.getOutputBlobHash()
                                                                        .toByteArray())));
                            }
                        }
                        case "governing_policy_hash" -> {
                            if (ev.getGoverningPolicyHash().size() == 32) {
                                out.add(
                                        new IndexEntry(
                                                "governing_policy_hash",
                                                java.util.HexFormat.of()
                                                        .formatHex(
                                                                ev.getGoverningPolicyHash()
                                                                        .toByteArray())));
                            }
                        }
                        case "decision_source" ->
                                out.add(
                                        new IndexEntry(
                                                "decision_source", ev.getDecisionSource().name()));
                        default -> {}
                    }
                }
                return List.copyOf(out);
            } catch (InvalidProtocolBufferException e) {
                return List.of();
            }
        }

        private static List<IndexEntry> extractHumanOversight(byte[] payload) {
            try {
                HumanOversightEvent ev = HumanOversightEvent.parseFrom(payload);
                AiActIndexableFields.Schema schema =
                        AiActIndexableFields.bySchemaHash(LifecycleSchemaHashes.HUMAN_OVERSIGHT);
                if (schema == null) return List.of();
                List<IndexEntry> out = new ArrayList<>();
                for (AiActIndexableFields.Field field : schema.fields()) {
                    switch (field.name()) {
                        case "action" -> out.add(new IndexEntry("action", ev.getAction().name()));
                        default -> {}
                    }
                }
                return List.copyOf(out);
            } catch (InvalidProtocolBufferException e) {
                return List.of();
            }
        }
    }
}
