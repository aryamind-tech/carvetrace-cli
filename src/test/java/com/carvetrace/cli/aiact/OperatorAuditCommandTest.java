/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.ai.proto.AiSessionEnded;
import com.carvetrace.protocol.ai.proto.AiSessionEvent;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;
import com.carvetrace.protocol.ai.proto.EndReason;
import com.carvetrace.protocol.ai.proto.OperatorIdentity;
import com.carvetrace.protocol.ai.proto.OperatorType;
import com.google.protobuf.ByteString;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class OperatorAuditCommandTest {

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

    @Test
    void honest_session_with_operator_passes_audit(@TempDir Path tmp) throws Exception {
        Path started = tmp.resolve("started.pb");
        Path ended = tmp.resolve("ended.pb");
        AiSessionStarted s =
                AiSessionStarted.newBuilder()
                        .setSessionId("sess-1")
                        .setStartedHlc(1000L)
                        .setOperator(goodOperator())
                        .build();
        AiSessionEnded e =
                AiSessionEnded.newBuilder()
                        .setSessionId("sess-1")
                        .setReason(EndReason.NORMAL)
                        .setEndedHlc(2000L)
                        .build();
        Files.write(started, s.toByteArray());
        Files.write(ended, e.toByteArray());

        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc =
                run(
                        new OperatorAuditCommand(),
                        out,
                        err,
                        "--started",
                        started.toString(),
                        "--ended",
                        ended.toString());
        assertEquals(0, rc, () -> "audit should pass, stdout=" + out + " stderr=" + err);
        assertTrue(out.toString().contains("verdict    = PASS"));
    }

    @Test
    void missing_operator_fails_strict_audit_passes_permissive(@TempDir Path tmp) throws Exception {
        Path started = tmp.resolve("started.pb");
        Path ended = tmp.resolve("ended.pb");
        AiSessionStarted s =
                AiSessionStarted.newBuilder().setSessionId("sess-2").setStartedHlc(1000L).build();
        AiSessionEnded e =
                AiSessionEnded.newBuilder()
                        .setSessionId("sess-2")
                        .setReason(EndReason.NORMAL)
                        .setEndedHlc(2000L)
                        .build();
        Files.write(started, s.toByteArray());
        Files.write(ended, e.toByteArray());

        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rcStrict =
                run(
                        new OperatorAuditCommand(),
                        out,
                        err,
                        "--started",
                        started.toString(),
                        "--ended",
                        ended.toString());
        assertEquals(2, rcStrict, "strict audit must fail with exit 2");

        StringWriter out2 = new StringWriter();
        int rcPermissive =
                run(
                        new OperatorAuditCommand(),
                        out2,
                        err,
                        "--started",
                        started.toString(),
                        "--ended",
                        ended.toString(),
                        "--permissive");
        assertEquals(0, rcPermissive, "permissive audit must pass with exit 0");
    }

    @Test
    void cli_accepts_ai_session_event_oneof_wrapper(@TempDir Path tmp) throws Exception {
        Path started = tmp.resolve("started-wrapped.pb");
        Path ended = tmp.resolve("ended-wrapped.pb");
        AiSessionEvent s =
                AiSessionEvent.newBuilder()
                        .setStarted(
                                AiSessionStarted.newBuilder()
                                        .setSessionId("sess-3")
                                        .setStartedHlc(1000L)
                                        .setOperator(goodOperator())
                                        .build())
                        .build();
        AiSessionEvent e =
                AiSessionEvent.newBuilder()
                        .setEnded(
                                AiSessionEnded.newBuilder()
                                        .setSessionId("sess-3")
                                        .setReason(EndReason.NORMAL)
                                        .setEndedHlc(2000L)
                                        .build())
                        .build();
        Files.write(started, s.toByteArray());
        Files.write(ended, e.toByteArray());

        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc =
                run(
                        new OperatorAuditCommand(),
                        out,
                        err,
                        "--started",
                        started.toString(),
                        "--ended",
                        ended.toString());
        assertEquals(0, rc, () -> "audit must accept oneof wrapper, stdout=" + out);
    }
}
