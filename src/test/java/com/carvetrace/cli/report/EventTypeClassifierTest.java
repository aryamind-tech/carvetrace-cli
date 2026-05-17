/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.report;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.google.protobuf.ByteString;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EventTypeClassifierTest {

    @Test
    void registry_match_wins_over_proto_and_heuristic() {
        byte[] hash = new byte[32];
        hash[0] = 1;
        EventTypeClassifier c =
                new EventTypeClassifier(
                        Map.of(
                                "0100000000000000000000000000000000000000000000000000000000000000",
                                "payment.processed.v1"));
        // Heuristic would say "ai.oversight.review" ; registry wins.
        String result =
                c.classify(hash, "inference_event_hash=abc".getBytes(StandardCharsets.UTF_8));
        assertEquals("payment.processed.v1", result);
    }

    @Test
    void proto_auto_detect_ai_inference() {
        AiInferenceEvent ev =
                AiInferenceEvent.newBuilder()
                        .setModelId("credit-scoring-v3.4.1")
                        .setModelVersionHash(ByteString.copyFrom(new byte[32]))
                        .build();
        String result = EventTypeClassifier.DEFAULT.classify(null, ev.toByteArray());
        assertEquals("ai.inference", result);
    }

    @Test
    void proto_auto_detect_human_oversight() {
        HumanOversightEvent ev =
                HumanOversightEvent.newBuilder()
                        .setInferenceEventHash(ByteString.copyFrom(new byte[32]))
                        .setReviewerKeyFingerprint(ByteString.copyFrom(new byte[32]))
                        .build();
        String result = EventTypeClassifier.DEFAULT.classify(null, ev.toByteArray());
        assertEquals("ai.oversight.review", result);
    }

    @Test
    void text_heuristic_fallback_for_oversight_emitter_format() {
        String payload = "inference_event_hash=deadbeef\naction=APPROVE\n";
        String result =
                EventTypeClassifier.DEFAULT.classify(
                        null, payload.getBytes(StandardCharsets.UTF_8));
        assertEquals("ai.oversight.review", result);
    }

    @Test
    void unrecognised_payload_returns_empty_string() {
        String result =
                EventTypeClassifier.DEFAULT.classify(null, "totally random data".getBytes());
        assertEquals("", result);
    }

    @Test
    void load_registry_from_json_file(@TempDir Path tmp) throws Exception {
        Path registry = tmp.resolve("registry.json");
        Files.writeString(
                registry,
                "{\n"
                        + "  \"0100000000000000000000000000000000000000000000000000000000000000\": \"foo.v1\",\n"
                        + "  \"0200000000000000000000000000000000000000000000000000000000000000\": \"bar.v2\"\n"
                        + "}");
        EventTypeClassifier c = EventTypeClassifier.loadRegistry(registry);
        byte[] h1 = new byte[32];
        h1[0] = 1;
        byte[] h2 = new byte[32];
        h2[0] = 2;
        assertEquals("foo.v1", c.classify(h1, new byte[0]));
        assertEquals("bar.v2", c.classify(h2, new byte[0]));
    }

    @Test
    void load_registry_missing_file_returns_default() throws Exception {
        EventTypeClassifier c = EventTypeClassifier.loadRegistry(Path.of("/no/such/file.json"));
        assertEquals(EventTypeClassifier.DEFAULT, c);
    }

    @Test
    void default_registry_classifies_retention_events_by_schema_hash() {
        // RetentionPolicyDeclaration, RetentionEnforcement, RetentionProof, SubjectKeyRevocation
        // are seeded in DEFAULT from LifecycleSchemaHashes, so emitting them with their
        // schema_hash classifies out-of-the-box (no operator registry JSON required).
        EventTypeClassifier c = EventTypeClassifier.DEFAULT;
        assertEquals(
                "lifecycle.retention.policy.declaration",
                c.classify(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes
                                .RETENTION_POLICY_DECLARATION,
                        new byte[0]));
        assertEquals(
                "lifecycle.retention.enforcement",
                c.classify(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes
                                .RETENTION_ENFORCEMENT,
                        new byte[0]));
        assertEquals(
                "lifecycle.retention.proof",
                c.classify(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.RETENTION_PROOF,
                        new byte[0]));
        assertEquals(
                "lifecycle.subject.key.revocation",
                c.classify(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes
                                .SUBJECT_KEY_REVOCATION,
                        new byte[0]));
    }

    @Test
    void default_registry_classifies_ai_act_lifecycle_events_by_schema_hash() {
        EventTypeClassifier c = EventTypeClassifier.DEFAULT;
        assertEquals(
                "ai.model.registration",
                c.classify(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.MODEL_REGISTRATION,
                        new byte[0]));
        assertEquals(
                "ai.dataset.reference",
                c.classify(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.DATASET_REFERENCE,
                        new byte[0]));
        assertEquals(
                "ai.bias.monitoring",
                c.classify(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.BIAS_MONITORING,
                        new byte[0]));
        assertEquals(
                "ai.biometric.match",
                c.classify(
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.BIOMETRIC_MATCH,
                        new byte[0]));
    }

    @Test
    void proto_auto_detect_biometric_match() {
        com.carvetrace.protocol.ai.proto.BiometricMatchEvent ev =
                com.carvetrace.protocol.ai.proto.BiometricMatchEvent.newBuilder()
                        .setMatchSessionId("airport-gate-A12")
                        .setMatchHlc(1715817600000L)
                        .setMatchPurpose("verification")
                        .setModelId("face-matcher-v2")
                        .setModelVersion("2.0.0")
                        .setModelVersionHash(ByteString.copyFrom(new byte[32]))
                        .setReferenceDatabaseEventHash(ByteString.copyFrom(new byte[32]))
                        .setReferenceDatabaseId("schengen-watchlist")
                        .setReferenceDatabaseSnapshotHash(ByteString.copyFrom(new byte[32]))
                        .setInputTemplateHash(ByteString.copyFrom(new byte[32]))
                        .setInputModality("face")
                        .setInputCaptureDeviceId("cam-12")
                        .build();
        EventTypeClassifier c = EventTypeClassifier.DEFAULT;
        byte[] hash = new byte[32];
        hash[0] = 7;
        assertEquals("ai.biometric.match", c.classify(hash, ev.toByteArray()));
    }

    @Test
    void registry_lookup_is_case_insensitive() {
        EventTypeClassifier c =
                new EventTypeClassifier(
                        Map.of(
                                "ABCDEF0000000000000000000000000000000000000000000000000000000000",
                                "mixed-case.v1"));
        byte[] hash = new byte[32];
        hash[0] = (byte) 0xab;
        hash[1] = (byte) 0xcd;
        hash[2] = (byte) 0xef;
        assertEquals("mixed-case.v1", c.classify(hash, new byte[0]));
    }
}
