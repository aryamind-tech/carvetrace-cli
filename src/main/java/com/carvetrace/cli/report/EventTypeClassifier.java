/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.report;

import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.ai.proto.AiSessionEnded;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;
import com.carvetrace.protocol.ai.proto.BiasMonitoringEvent;
import com.carvetrace.protocol.ai.proto.BiometricMatchEvent;
import com.carvetrace.protocol.ai.proto.DatasetReferenceEvent;
import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.carvetrace.protocol.ai.proto.RetentionEvent;
import com.carvetrace.protocol.evidence_ai.proto.ModelRegistrationEvent;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;

/**
 * USER.REPORT.UPGRADE.V2 D4 — multi-strategy event-type classifier for
 * EventManifestEntry.event_type. Resolves in priority order :
 *
 * <ol>
 *   <li>Operator-provided registry (hex schema_hash → event_type string), loaded from a JSON file
 *       via {@link #loadRegistry(Path)} and supplied at construction.
 *   <li>Proto auto-detection : try to parse the payload bytes as one of the protocol's well-known
 *       AI event types ({@code AiInferenceEvent}, {@code HumanOversightEvent}, {@code
 *       AiSessionStarted}, {@code AiSessionEnded}, {@code RetentionEvent}). The first parse that
 *       surfaces a non-empty discriminating field wins.
 *   <li>Text-prefix heuristic : recognises the {@code OversightEmitter}'s key=value text format
 *       (lines starting with {@code inference_event_hash=}) as {@code "ai.oversight.review"}.
 *   <li>Empty string (renderer shows {@code "—"}).
 * </ol>
 *
 * <p>This replaces the inlined heuristic in {@link ReportEventManifestBuilder}.classify.
 */
public final class EventTypeClassifier {

    private static final HexFormat HEX = HexFormat.of();
    private static final ObjectMapper MAPPER = new ObjectMapper();

    /**
     * Out-of-the-box registry seeded with the {@link
     * com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes} mapping for every AI Act lifecycle
     * event type CarveTrace emits today. Operators that supply their own registry override / extend
     * this list ; out-of-the-box, every chain-emitted lifecycle event surfaces with its canonical
     * label without operator configuration.
     */
    public static final EventTypeClassifier DEFAULT = new EventTypeClassifier(seedRegistry());

    private static Map<String, String> seedRegistry() {
        Map<String, String> m = new HashMap<>();
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.MODEL_REGISTRATION),
                "ai.model.registration");
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.DATASET_REFERENCE),
                "ai.dataset.reference");
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.BIAS_MONITORING),
                "ai.bias.monitoring");
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.BIOMETRIC_MATCH),
                "ai.biometric.match");
        m.put(
                HEX.formatHex(com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.AI_INFERENCE),
                "ai.inference");
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.HUMAN_OVERSIGHT),
                "ai.oversight");
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.AI_SESSION_EVENT),
                "ai.session.started");
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes
                                .RETENTION_POLICY_DECLARATION),
                "lifecycle.retention.policy.declaration");
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes
                                .RETENTION_ENFORCEMENT),
                "lifecycle.retention.enforcement");
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.RETENTION_PROOF),
                "lifecycle.retention.proof");
        m.put(
                HEX.formatHex(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes
                                .SUBJECT_KEY_REVOCATION),
                "lifecycle.subject.key.revocation");
        return m;
    }

    private final Map<String, String> schemaHashToType;

    public EventTypeClassifier(Map<String, String> schemaHashToType) {
        Objects.requireNonNull(schemaHashToType, "schemaHashToType");
        // Lowercase keys so callers can pass any case.
        Map<String, String> normalised = new HashMap<>(schemaHashToType.size());
        for (Map.Entry<String, String> e : schemaHashToType.entrySet()) {
            normalised.put(e.getKey().toLowerCase(), e.getValue());
        }
        this.schemaHashToType = Map.copyOf(normalised);
    }

    /**
     * Classify an event. Strategy order is registry → proto auto-detect → text heuristic → empty.
     */
    public String classify(byte[] schemaHash, byte[] payload) {
        // 1. Registry hit.
        if (schemaHash != null && schemaHash.length > 0) {
            String registered = schemaHashToType.get(HEX.formatHex(schemaHash));
            if (registered != null) {
                return registered;
            }
        }
        // 2. Proto auto-detection.
        String detected = autoDetectProto(payload);
        if (!detected.isEmpty()) return detected;
        // 3. Text-prefix heuristic.
        if (payload != null && payload.length > 0) {
            String head =
                    new String(payload, 0, Math.min(payload.length, 64), StandardCharsets.UTF_8);
            if (head.startsWith("inference_event_hash=")) {
                return "ai.oversight.review";
            }
        }
        return "";
    }

    private static String autoDetectProto(byte[] payload) {
        if (payload == null || payload.length == 0) return "";
        // Protobuf wire format is permissive : payload of one type often parses cleanly as
        // another type whose fields share wire types at the same numbers. Discrimination
        // therefore relies on per-type DISTINGUISHING-FIELD invariants (typically a 32-byte
        // hash that the canonical writer always sets) plus order : the AI Act protos are
        // tried first because they have multi-field invariants ; AiInference comes next ;
        // session events last because their string-only field-1 makes them easy to false-
        // positive.

        // CARVETRACE.AI_ACT.PRIMITIVES — AI Act lifecycle types FIRST so a payload that
        // would otherwise parse as a session event surfaces correctly.
        //
        // CARVETRACE.ARTICLE_12_2C_12_4.BIOMETRIC_MATCH — biometric checked first because
        // BiometricMatchEvent has the strongest multi-field invariant (match_session_id +
        // match_hlc > 0 + reference_database_id + input_template_hash 32 bytes).
        try {
            BiometricMatchEvent e = BiometricMatchEvent.parseFrom(payload);
            if (!e.getMatchSessionId().isEmpty()
                    && e.getMatchHlc() > 0
                    && !e.getReferenceDatabaseId().isEmpty()
                    && e.getInputTemplateHash().size() == 32) {
                return "ai.biometric.match";
            }
        } catch (Exception ignored) {
            // fall through
        }
        try {
            DatasetReferenceEvent e = DatasetReferenceEvent.parseFrom(payload);
            if (!e.getDatasetId().isEmpty()
                    && e.getDatasetHash().size() == 32
                    && !e.getDatasetRole().isEmpty()) {
                return "ai.dataset.reference";
            }
        } catch (Exception ignored) {
            // fall through
        }
        try {
            BiasMonitoringEvent e = BiasMonitoringEvent.parseFrom(payload);
            if (!e.getModelId().isEmpty()
                    && e.getModelVersionHash().size() == 32
                    && e.getMetricsCount() > 0) {
                return "ai.bias.monitoring";
            }
        } catch (Exception ignored) {
            // fall through
        }
        try {
            ModelRegistrationEvent e = ModelRegistrationEvent.parseFrom(payload);
            // Require non-empty version field (4) to distinguish from a minimal AiInference
            // payload (which also has string at 1 + 32-byte bytes at 2 but never sets
            // version since AiInference's field 4 is "decision").
            if (!e.getModelId().isEmpty()
                    && e.getModelHash().size() == 32
                    && !e.getVersion().isEmpty()) {
                return "ai.model.registration";
            }
        } catch (Exception ignored) {
            // fall through
        }
        // HumanOversightEvent : 2 mandatory 32-byte hash fields — strong discriminator.
        try {
            HumanOversightEvent e = HumanOversightEvent.parseFrom(payload);
            if (e.getInferenceEventHash().size() == 32
                    && e.getReviewerKeyFingerprint().size() == 32) {
                return "ai.oversight.review";
            }
        } catch (Exception ignored) {
            // fall through
        }
        // AiInferenceEvent : model_version_hash 32 bytes is mandatory.
        try {
            AiInferenceEvent e = AiInferenceEvent.parseFrom(payload);
            if (e.getModelVersionHash().size() == 32 && !e.getModelId().isEmpty()) {
                return "ai.inference";
            }
        } catch (Exception ignored) {
            // fall through
        }
        try {
            RetentionEvent e = RetentionEvent.parseFrom(payload);
            if (e.getPreRetentionChainRoot().size() == 32
                    && e.getPostRetentionChainRoot().size() == 32) {
                return "ai.retention";
            }
        } catch (Exception ignored) {
            // fall through
        }
        // Session events last — tightened with a 32-byte hash discriminator to prevent
        // false-positives on dataset / inference payloads.
        try {
            AiSessionStarted e = AiSessionStarted.parseFrom(payload);
            if (!e.getSessionId().isEmpty() && e.getModelVersionHash().size() == 32) {
                return "ai.session.started";
            }
        } catch (Exception ignored) {
            // fall through
        }
        try {
            AiSessionEnded e = AiSessionEnded.parseFrom(payload);
            if (!e.getSessionId().isEmpty() && e.getSessionStartHash().size() == 32) {
                return "ai.session.ended";
            }
        } catch (Exception ignored) {
            // fall through
        }
        return "";
    }

    /**
     * Load a hex-schema-hash → event-type-string mapping from a JSON file. Expected shape :
     *
     * <pre>{@code
     * {
     *   "a1b2c3...(64 hex chars)": "payment.processed.v1",
     *   "deadbeef...(64 hex chars)": "shipment.confirmed.v2"
     * }
     * }</pre>
     *
     * Unknown keys are ignored ; malformed values are skipped. Returns an empty registry on read
     * failure (caller logs).
     */
    public static EventTypeClassifier loadRegistry(Path file) throws IOException {
        if (file == null || !Files.isRegularFile(file)) {
            return DEFAULT;
        }
        JsonNode root = MAPPER.readTree(Files.readAllBytes(file));
        if (!root.isObject()) {
            throw new IOException(
                    "event-type registry " + file + " must be a JSON object {hex: string}");
        }
        Map<String, String> map = new HashMap<>();
        root.fields()
                .forEachRemaining(
                        e -> {
                            if (e.getValue().isTextual()) {
                                map.put(e.getKey(), e.getValue().asText());
                            }
                        });
        return new EventTypeClassifier(map);
    }
}
