/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.chain.HashComputer;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.evidence_ai.proto.ModelRegistrationEvent;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.verify.chain.EnvelopeStreamCodec;
import com.carvetrace.verify.model.ModelRegistrationCoverageAudit;
import com.google.protobuf.ByteString;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/**
 * CARVETRACE.FORGEABILITY Phase F1 — pins the equality contract : the new {@code carvetrace ai-act
 * model-coverage-audit} CLI verb produces the SAME verdict that {@link
 * ModelRegistrationCoverageAudit} produces directly on the same chain. No re-derivation in the CLI
 * layer ; the command is a thin shim.
 */
class ModelCoverageAuditCommandTest {

    private static byte[] fill32(byte b) {
        byte[] out = new byte[32];
        java.util.Arrays.fill(out, b);
        return out;
    }

    private static int run(Object cmd, StringWriter out, StringWriter err, String... args) {
        CommandLine c = new CommandLine(cmd);
        c.setOut(new PrintWriter(out));
        c.setErr(new PrintWriter(err));
        return c.execute(args);
    }

    private static CarveEvent buildEvent(
            EventHash parent, long hlc, byte[] schemaHash, byte[] producerKeyFp, byte[] payload) {
        EventHash hash =
                HashComputer.computeHash(
                        parent, hlc, schemaHash, producerKeyFp, payload, List.of());
        return new CarveEvent(
                hash,
                parent,
                hlc,
                schemaHash,
                producerKeyFp,
                payload,
                new byte[0],
                new ArrayList<>());
    }

    private static byte[] modelRegistrationPayload(String modelId, byte[] modelHash) {
        return ModelRegistrationEvent.newBuilder()
                .setModelId(modelId)
                .setModelHash(ByteString.copyFrom(modelHash))
                .setVersion("1.0")
                .build()
                .toByteArray();
    }

    private static byte[] inferencePayload(byte[] modelVersionHash) {
        return AiInferenceEvent.newBuilder()
                .setModelId("m1")
                .setModelVersionHash(ByteString.copyFrom(modelVersionHash))
                .build()
                .toByteArray();
    }

    private static Path writeChain(Path dir, String name, List<CarveEvent> chain) throws Exception {
        Path p = dir.resolve(name);
        Files.write(p, EnvelopeStreamCodec.encodeAll(chain));
        return p;
    }

    @Test
    void honest_chain_registered_before_inference_PASSES_via_CLI(@TempDir Path tmp)
            throws Exception {
        byte[] producerFp = fill32((byte) 0x11);
        byte[] modelHash = fill32((byte) 0xAA);
        CarveEvent registration =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.MODEL_REGISTRATION,
                        producerFp,
                        modelRegistrationPayload("m1", modelHash));
        CarveEvent inference =
                buildEvent(
                        registration.hash(),
                        200L,
                        LifecycleSchemaHashes.AI_INFERENCE,
                        producerFp,
                        inferencePayload(modelHash));
        Path chain = writeChain(tmp, "events.proto", List.of(registration, inference));

        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc = run(new ModelCoverageAuditCommand(), out, err, "--events", chain.toString());
        assertEquals(0, rc, () -> "honest chain : " + out + " / " + err);
        assertTrue(out.toString().contains("verdict    = PASS"));
        assertTrue(out.toString().contains("inference : 1 resolved / 1 observed"));
    }

    @Test
    void inference_referencing_LATER_registration_FAILS_via_CLI(@TempDir Path tmp)
            throws Exception {
        // THE F1 PROOF — precedence violation : inference at HLC=100 references a
        // registration that lands at HLC=200. ModelRegistrationCoverageAudit's
        // findReferentBefore rejects this. The CLI surface MUST surface the same GAP.
        byte[] producerFp = fill32((byte) 0x11);
        byte[] modelHash = fill32((byte) 0xAA);
        CarveEvent inferenceTooEarly =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.AI_INFERENCE,
                        producerFp,
                        inferencePayload(modelHash));
        CarveEvent lateRegistration =
                buildEvent(
                        inferenceTooEarly.hash(),
                        200L,
                        LifecycleSchemaHashes.MODEL_REGISTRATION,
                        producerFp,
                        modelRegistrationPayload("m1", modelHash));
        Path chain = writeChain(tmp, "events.proto", List.of(inferenceTooEarly, lateRegistration));

        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc = run(new ModelCoverageAuditCommand(), out, err, "--events", chain.toString());
        assertNotEquals(0, rc, "registration-after-inference MUST FAIL the CLI audit");
        assertEquals(2, rc);
    }

    @Test
    void CLI_verdict_EQUALS_audit_verdict_on_same_chain(@TempDir Path tmp) throws Exception {
        // F1 EQUALITY CONTRACT (U1 pattern) : the CLI surface returns the SAME verdict
        // (and the same per-field counts) as ModelRegistrationCoverageAudit on the same
        // chain. Any divergence here means the CLI is re-deriving — the F1 fix would be
        // void.
        byte[] producerFp = fill32((byte) 0x11);
        byte[] modelHash = fill32((byte) 0xAA);
        byte[] danglingHash = fill32((byte) 0xBB);
        CarveEvent registration =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.MODEL_REGISTRATION,
                        producerFp,
                        modelRegistrationPayload("m1", modelHash));
        CarveEvent honestInference =
                buildEvent(
                        registration.hash(),
                        200L,
                        LifecycleSchemaHashes.AI_INFERENCE,
                        producerFp,
                        inferencePayload(modelHash));
        CarveEvent danglingInference =
                buildEvent(
                        honestInference.hash(),
                        300L,
                        LifecycleSchemaHashes.AI_INFERENCE,
                        producerFp,
                        inferencePayload(danglingHash));
        List<CarveEvent> chain = List.of(registration, honestInference, danglingInference);
        Path chainFile = writeChain(tmp, "events.proto", chain);

        // Engine answer.
        ModelRegistrationCoverageAudit.Verdict engineVerdict =
                ModelRegistrationCoverageAudit.audit(chain.iterator());

        // CLI answer.
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc =
                run(
                        new ModelCoverageAuditCommand(),
                        out,
                        err,
                        "--events",
                        chainFile.toString(),
                        "--format",
                        "json");
        assertEquals(engineVerdict.ok() ? 0 : 2, rc, "exit code must match engine ok()");
        // Both per-field counts visible in JSON output.
        assertTrue(
                out.toString()
                        .contains(
                                "\"inferenceEventsResolved\":"
                                        + engineVerdict.inferenceEventsResolved()),
                "CLI inferenceEventsResolved must equal engine value : " + out);
        assertTrue(
                out.toString()
                        .contains(
                                "\"inferenceEventsObserved\":"
                                        + engineVerdict.inferenceEventsObserved()));
    }
}
