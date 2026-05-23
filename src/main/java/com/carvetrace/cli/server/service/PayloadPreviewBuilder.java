/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.ai.proto.BiometricMatchEvent;
import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.evidence_ai.proto.ModelRegistrationEvent;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.Message;
import com.google.protobuf.Parser;
import com.google.protobuf.util.JsonFormat;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * Render an event payload as human-readable text for the dashboard. Three paths, in order :
 *
 * <ol>
 *   <li><b>Known protobuf schema</b> — the AI Act first-class messages (inference, oversight,
 *       biometric match, model registration) parse via their generated {@code parseFrom} and emit
 *       canonical JSON via {@link JsonFormat#printer()}. Maps the same schemaHash discriminator the
 *       proof / bundle use, so the dashboard preview is structurally identical to what the auditor
 *       sees in the report.
 *   <li><b>JSON producer</b> — payload starts with {@code {} or {@code [} ; return UTF-8 as-is.
 *       Covers v0.2.x JSON producers + existing test fixtures.
 *   <li><b>Unknown binary</b> — return {@code null}. UI falls back to the raw hex view.
 * </ol>
 *
 * Static — stateless after class init.
 */
public final class PayloadPreviewBuilder {

    private PayloadPreviewBuilder() {}

    /** schemaHash → message parser for the 4 first-class typed schemas the demo can emit. */
    private static final Map<ByteString, Parser<? extends Message>> PARSERS =
            Map.of(
                    ByteString.copyFrom(LifecycleSchemaHashes.AI_INFERENCE),
                    AiInferenceEvent.parser(),
                    ByteString.copyFrom(LifecycleSchemaHashes.HUMAN_OVERSIGHT),
                    HumanOversightEvent.parser(),
                    ByteString.copyFrom(LifecycleSchemaHashes.BIOMETRIC_MATCH),
                    BiometricMatchEvent.parser(),
                    ByteString.copyFrom(LifecycleSchemaHashes.MODEL_REGISTRATION),
                    ModelRegistrationEvent.parser());

    /**
     * Build a JSON or UTF-8 preview of the payload. Returns {@code null} when neither the
     * schemaHash registry nor the JSON-sniff path can decode the bytes.
     */
    public static String preview(CarveEvent ev) {
        if (ev == null || ev.payload() == null) return null;
        // Path 1 — known protobuf schema.
        Parser<? extends Message> parser = PARSERS.get(ByteString.copyFrom(ev.schemaHash()));
        if (parser != null) {
            try {
                Message msg = parser.parseFrom(ev.payload());
                return JsonFormat.printer().includingDefaultValueFields().print(msg);
            } catch (InvalidProtocolBufferException e) {
                // Schema-tagged but payload is malformed. Don't blow up the listing — fall through.
            }
        }
        // Path 2 — UTF-8 JSON producer.
        String utf8 = new String(ev.payload(), StandardCharsets.UTF_8);
        String trimmed = utf8.stripLeading();
        if (!trimmed.isEmpty() && (trimmed.charAt(0) == '{' || trimmed.charAt(0) == '[')) {
            return utf8;
        }
        // Path 3 — unknown binary.
        return null;
    }

    /**
     * Truncate a preview to {@code limit} characters for the events list. Appends an ellipsis when
     * truncation happens. Returns {@code null} when the preview is null.
     */
    public static String truncate(String preview, int limit) {
        if (preview == null) return null;
        return preview.length() > limit ? preview.substring(0, limit) + "…" : preview;
    }
}
