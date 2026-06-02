/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.report;

import com.carvetrace.verify.article12.classifier.EventTypeClassifier;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

/**
 * File-loading wrapper for operator-supplied event-type registries. Kept out of {@link
 * EventTypeClassifier} (which lives in {@code carvetrace-verify}) because that module is
 * deliberately dependency-minimal and excludes Jackson — see the classifier's package javadoc.
 */
public final class EventTypeClassifierFileLoader {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private EventTypeClassifierFileLoader() {}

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
     * Unknown keys are ignored ; malformed values are skipped. Returns {@link
     * EventTypeClassifier#DEFAULT} when the file is null or doesn't exist.
     */
    public static EventTypeClassifier loadRegistry(Path file) throws IOException {
        if (file == null || !Files.isRegularFile(file)) {
            return EventTypeClassifier.DEFAULT;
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
