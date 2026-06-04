/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.carvetrace.protocol.chain.HashComputer;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * CARVETRACE.FORGEABILITY Phase U3 — event type is determined by the signed schema_hash, never by
 * content scan. Pre-U3 {@link EventQueryService#resolveEventType} preferred a {@code
 * "event_type":"…"} UTF-8 substring in the payload over the schema_hash registry. An attacker could
 * include the substring in any payload and the Events UI would mislabel the row. That bug was the
 * twin of the {@code autoDetectProto} bug N4 removed in the classifier ; U3 removes the surviving
 * query-layer copy.
 */
class EventQueryServiceTypeResolutionTest {

    private static byte[] fill32(byte b) {
        byte[] out = new byte[32];
        java.util.Arrays.fill(out, b);
        return out;
    }

    private static CarveEvent buildEvent(byte[] schemaHash, byte[] payload) {
        byte[] producerFp = fill32((byte) 0x11);
        EventHash hash =
                HashComputer.computeHash(
                        EventHash.GENESIS, 0L, schemaHash, producerFp, payload, List.of());
        return new CarveEvent(
                hash,
                EventHash.GENESIS,
                0L,
                schemaHash,
                producerFp,
                payload,
                new byte[0],
                new ArrayList<>());
    }

    @Test
    void event_with_signed_inference_hash_classifies_as_ai_inference_even_when_payload_lies() {
        // THE U3 GAP-CLOSE PROOF. Payload contains the forgeable substring
        // "event_type":"ai.oversight" but the SIGNED schema_hash is AI_INFERENCE.
        // Pre-U3 : extractEventType returned "ai.oversight" via the JSON scan.
        // Post-U3 : extractEventType returns "ai.inference" via the registry —
        // type by signed hash, content never consulted.
        byte[] lyingPayload = "{\"event_type\":\"ai.oversight\",\"x\":1}".getBytes();
        CarveEvent e = buildEvent(LifecycleSchemaHashes.AI_INFERENCE, lyingPayload);
        assertEquals(
                "ai.inference",
                EventQueryService.resolveEventType(e),
                "signed schema_hash MUST win over forgeable JSON substring : "
                        + "type by signed hash, never by content");
    }

    @Test
    void event_with_signed_oversight_hash_classifies_as_oversight() {
        CarveEvent e = buildEvent(LifecycleSchemaHashes.HUMAN_OVERSIGHT, new byte[0]);
        assertEquals("ai.oversight", EventQueryService.resolveEventType(e));
    }

    @Test
    void event_with_unknown_schema_hash_returns_null_even_when_payload_carries_type_string() {
        // Post-U3 : zero/unknown schema_hash → null (UNRECOGNIZED), regardless of payload bytes.
        byte[] lyingPayload =
                "{\"event_type\":\"ai.inference\",\"hint\":\"please classify me\"}".getBytes();
        CarveEvent e = buildEvent(new byte[32], lyingPayload);
        assertNull(
                EventQueryService.resolveEventType(e),
                "unknown schema_hash → null ; payload content is NEVER inspected post-U3");
    }
}
