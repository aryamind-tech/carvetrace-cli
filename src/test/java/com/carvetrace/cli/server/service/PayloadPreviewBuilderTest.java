/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.event.MultiPartyMode;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.google.protobuf.ByteString;
import java.util.List;
import org.junit.jupiter.api.Test;

class PayloadPreviewBuilderTest {

    @Test
    void preview_decodes_known_protobuf_schema_to_json() {
        AiInferenceEvent payload =
                AiInferenceEvent.newBuilder()
                        .setModelId("facebook/bart-large-mnli")
                        .setModelVersionHash(ByteString.copyFrom(new byte[32]))
                        .setDecision("good fit")
                        .setConfidence(0.9248f)
                        .build();
        CarveEvent ev = newEvent(LifecycleSchemaHashes.AI_INFERENCE, payload.toByteArray());

        String out = PayloadPreviewBuilder.preview(ev);

        // JsonFormat emits multi-line by default ; key markers must be present.
        assertThat(out).isNotNull();
        assertThat(out).contains("\"modelId\"");
        assertThat(out).contains("\"facebook/bart-large-mnli\"");
        assertThat(out).contains("\"decision\"");
        assertThat(out).contains("\"good fit\"");
    }

    @Test
    void preview_returns_utf8_for_json_payload() {
        byte[] json = "{\"tx_id\":\"t-1\",\"event_type\":\"created\"}".getBytes();
        CarveEvent ev = newEvent(new byte[32], json);

        String out = PayloadPreviewBuilder.preview(ev);

        assertThat(out).isEqualTo("{\"tx_id\":\"t-1\",\"event_type\":\"created\"}");
    }

    @Test
    void preview_returns_null_for_unknown_binary() {
        CarveEvent ev = newEvent(new byte[32], new byte[] {0x01, 0x02, 0x03, (byte) 0xff});

        assertThat(PayloadPreviewBuilder.preview(ev)).isNull();
    }

    @Test
    void preview_falls_back_to_null_when_proto_schema_tag_but_garbage_bytes() {
        // schemaHash tags it as AI_INFERENCE but the bytes don't parse as that message.
        CarveEvent ev =
                newEvent(LifecycleSchemaHashes.AI_INFERENCE, new byte[] {(byte) 0xff, 0x00});

        // Malformed proto + no JSON sniff hit → null. Doesn't throw.
        assertThat(PayloadPreviewBuilder.preview(ev)).isNull();
    }

    @Test
    void truncate_appends_ellipsis_above_limit() {
        assertThat(PayloadPreviewBuilder.truncate("abcdefghij", 5)).isEqualTo("abcde…");
        assertThat(PayloadPreviewBuilder.truncate("abc", 5)).isEqualTo("abc");
        assertThat(PayloadPreviewBuilder.truncate(null, 5)).isNull();
    }

    private static CarveEvent newEvent(byte[] schemaHash, byte[] payload) {
        EventHash zero = EventHash.GENESIS;
        byte[] keyFp = new byte[32];
        byte[] sig = new byte[64];
        return new CarveEvent(
                zero,
                zero,
                0L,
                schemaHash,
                keyFp,
                payload,
                sig,
                List.of(),
                MultiPartyMode.NONE,
                List.of(),
                List.of(sig),
                0);
    }
}
