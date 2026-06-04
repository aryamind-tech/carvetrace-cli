/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.ai.proto.AiSessionEnded;
import com.carvetrace.protocol.ai.proto.AiSessionEvent;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;
import com.carvetrace.protocol.ai.proto.EndReason;
import com.carvetrace.protocol.ai.proto.OperatorIdentity;
import com.carvetrace.protocol.ai.proto.OperatorType;
import com.carvetrace.protocol.chain.HashComputer;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.verify.chain.EnvelopeStreamCodec;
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
 * CARVETRACE.FORGEABILITY Phase N1 — the {@code carvetrace operator-audit} CLI is now
 * chain-resolved only. Pre-N1 the command accepted two caller-paired proto files
 * ({@code --started s.pb --ended e.pb}) with NO chain cross-check. An attacker could pair an
 * honest start (producer X) with a forged end (producer Y) and the verdict came back PASS.
 *
 * <p>Post-N1 the command takes {@code --events <raw/events.proto>} + {@code --session-id <id>},
 * walks the chain, asserts both halves share the same producer_key_fingerprint and start.hlc
 * &lt; end.hlc before running the proto-level audit. The file-pair surface is GONE.
 */
class OperatorAuditCommandTest {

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

    private static OperatorIdentity goodOperator() {
        return OperatorIdentity.newBuilder()
                .setType(OperatorType.OPERATOR_TYPE_HUMAN_INDIVIDUAL)
                .setOperatorPseudonym(
                        "a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8")
                .setOperatorRole("DPO")
                .setOperatorKeyFingerprint(ByteString.copyFrom(new byte[32]))
                .build();
    }

    private static byte[] startedPayload(String sessionId, boolean withOperator) {
        AiSessionStarted.Builder s =
                AiSessionStarted.newBuilder().setSessionId(sessionId).setStartedHlc(1000L);
        if (withOperator) s.setOperator(goodOperator());
        return AiSessionEvent.newBuilder().setStarted(s.build()).build().toByteArray();
    }

    private static byte[] endedPayload(String sessionId) {
        return AiSessionEvent.newBuilder()
                .setEnded(
                        AiSessionEnded.newBuilder()
                                .setSessionId(sessionId)
                                .setReason(EndReason.NORMAL)
                                .setEndedHlc(2000L)
                                .build())
                .build()
                .toByteArray();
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

    private static Path writeChain(Path dir, String name, List<CarveEvent> events)
            throws Exception {
        Path p = dir.resolve(name);
        Files.write(p, EnvelopeStreamCodec.encodeAll(events));
        return p;
    }

    @Test
    void honest_chain_resolved_session_passes(@TempDir Path tmp) throws Exception {
        byte[] producerFp = fill32((byte) 0x11);
        CarveEvent start =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        producerFp,
                        startedPayload("sess-1", true));
        CarveEvent end =
                buildEvent(
                        start.hash(),
                        200L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        producerFp,
                        endedPayload("sess-1"));
        Path chain = writeChain(tmp, "events.proto", List.of(start, end));

        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc =
                run(
                        new OperatorAuditCommand(),
                        out,
                        err,
                        "--events",
                        chain.toString(),
                        "--session-id",
                        "sess-1");
        assertEquals(0, rc, () -> "honest pair, stdout=" + out + " stderr=" + err);
        assertTrue(out.toString().contains("verdict    = PASS"));
        assertTrue(out.toString().contains("SESSION_PAIR_RESOLVED"));
        assertTrue(out.toString().contains("SESSION_PAIR_PRODUCER_MATCH"));
        assertTrue(out.toString().contains("SESSION_PAIR_HLC_ORDER"));
    }

    @Test
    void impersonation_pair_FAILS_via_CLI_post_N1(@TempDir Path tmp) throws Exception {
        // THE N1 GAP-CLOSE PROOF (CLI-level). Pre-N1 this exact attack was demoable :
        // an attacker pre-N1 would run `carvetrace operator-audit --started honest.pb
        // --ended forged.pb` and get back `verdict = PASS` because the pure-proto audit
        // had no cross-check on the envelope's producer fingerprint. Post-N1 the same
        // chain (start from producer X, end from producer Y) is REJECTED loudly by the
        // CLI with SESSION_PAIR_PRODUCER_MATCH failing.
        byte[] honestProducerFp = fill32((byte) 0x11);
        byte[] attackerProducerFp = fill32((byte) 0xAA);
        CarveEvent honestStart =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        honestProducerFp,
                        startedPayload("sess-1", true));
        CarveEvent forgedEnd =
                buildEvent(
                        honestStart.hash(),
                        200L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        attackerProducerFp,
                        endedPayload("sess-1"));
        Path chain = writeChain(tmp, "events.proto", List.of(honestStart, forgedEnd));

        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc =
                run(
                        new OperatorAuditCommand(),
                        out,
                        err,
                        "--events",
                        chain.toString(),
                        "--session-id",
                        "sess-1");
        assertNotEquals(0, rc, () -> "impersonation MUST be rejected at CLI : " + out);
        assertEquals(2, rc);
        assertTrue(
                out.toString().contains("SESSION_PAIR_PRODUCER_MATCH"),
                "CLI output must surface the producer-fingerprint mismatch finding : " + out);
        assertTrue(
                out.toString().contains("impersonation"),
                "CLI output must flag impersonation in the reason : " + out);
    }

    @Test
    void missing_end_event_FAILS_via_CLI(@TempDir Path tmp) throws Exception {
        byte[] producerFp = fill32((byte) 0x11);
        CarveEvent start =
                buildEvent(
                        EventHash.GENESIS,
                        100L,
                        LifecycleSchemaHashes.AI_SESSION_EVENT,
                        producerFp,
                        startedPayload("sess-1", true));
        Path chain = writeChain(tmp, "events.proto", List.of(start));

        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc =
                run(
                        new OperatorAuditCommand(),
                        out,
                        err,
                        "--events",
                        chain.toString(),
                        "--session-id",
                        "sess-1");
        assertEquals(2, rc);
        assertTrue(out.toString().contains("SESSION_PAIR_RESOLVED"));
        assertTrue(out.toString().contains("ended=false"));
    }

    @Test
    void legacy_file_pair_flags_are_NO_LONGER_accepted(@TempDir Path tmp) throws Exception {
        // The pre-N1 CLI accepted `--started X --ended Y`. Post-N1 these option names
        // do not exist on the command anymore — picocli rejects them with a usage error.
        Path s = Files.write(tmp.resolve("s.pb"), startedPayload("sess-1", true));
        Path e = Files.write(tmp.resolve("e.pb"), endedPayload("sess-1"));
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc =
                run(
                        new OperatorAuditCommand(),
                        out,
                        err,
                        "--started",
                        s.toString(),
                        "--ended",
                        e.toString());
        assertNotEquals(0, rc, "legacy --started/--ended flags MUST be unreachable post-N1");
        String combined = err.toString() + out.toString();
        assertTrue(
                combined.toLowerCase().contains("unknown")
                        || combined.toLowerCase().contains("required")
                        || combined.toLowerCase().contains("missing"),
                "picocli must surface a usage error for the removed flags : " + combined);
    }
}
