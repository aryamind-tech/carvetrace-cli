/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.report;

import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.ai.proto.AiSessionEnded;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;
import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.carvetrace.protocol.ai.proto.RetentionEvent;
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

    /** Empty registry — proto + heuristic only. */
    public static final EventTypeClassifier DEFAULT = new EventTypeClassifier(Map.of());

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
        // Try the AI event family in narrowest-discriminator-first order. A successful parse
        // that surfaces a SPECIFIC field tagged as 1 (model_hash for AiInferenceEvent,
        // inference_event_hash for HumanOversightEvent, etc.) is taken as a positive
        // identification ; generic empty parses don't count.
        try {
            AiInferenceEvent e = AiInferenceEvent.parseFrom(payload);
            if (e.getModelVersionHash().size() == 32 && !e.getModelId().isEmpty()) {
                return "ai.inference";
            }
        } catch (Exception ignored) {
            // fall through
        }
        try {
            HumanOversightEvent e = HumanOversightEvent.parseFrom(payload);
            if (e.getInferenceEventHash().size() == 32
                    && e.getReviewerKeyFingerprint().size() == 32) {
                return "ai.oversight.review";
            }
        } catch (Exception ignored) {
            // fall through
        }
        try {
            AiSessionStarted e = AiSessionStarted.parseFrom(payload);
            if (!e.getSessionId().isEmpty()) {
                return "ai.session.started";
            }
        } catch (Exception ignored) {
            // fall through
        }
        try {
            AiSessionEnded e = AiSessionEnded.parseFrom(payload);
            if (!e.getSessionId().isEmpty()) {
                return "ai.session.ended";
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
