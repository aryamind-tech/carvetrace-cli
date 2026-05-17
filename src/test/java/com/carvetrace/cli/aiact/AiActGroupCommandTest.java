/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.ai.proto.AiSessionEnded;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;
import com.carvetrace.protocol.ai.proto.BiometricMatchEvent;
import com.carvetrace.protocol.ai.proto.EndReason;
import com.carvetrace.protocol.ai.proto.MatchOutcome;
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

class AiActGroupCommandTest {

    private static int run(Object cmd, StringWriter out, StringWriter err, String... args) {
        CommandLine c = new CommandLine(cmd);
        c.setOut(new PrintWriter(out));
        c.setErr(new PrintWriter(err));
        return c.execute(args);
    }

    @Test
    void ai_act_group_help_lists_subcommands() {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc = run(new AiActGroupCommand(), out, err, "--help");
        assertEquals(0, rc);
        String help = out.toString();
        assertTrue(help.contains("ai-act"), () -> "ai-act in help: " + help);
        assertTrue(help.contains("model-register"), () -> "model-register in help: " + help);
        assertTrue(help.contains("dataset-reference"), () -> "dataset-reference in help");
        assertTrue(help.contains("bias-attest"), () -> "bias-attest in help");
        assertTrue(help.contains("operator-audit"), () -> "operator-audit in help");
        assertTrue(help.contains("biometric-audit"), () -> "biometric-audit in help");
        assertTrue(help.contains("audit"), () -> "audit (unified) in help");
    }

    @Test
    void ai_act_audit_runs_12_2a_when_session_files_supplied(@TempDir Path tmp) throws Exception {
        OperatorIdentity op =
                OperatorIdentity.newBuilder()
                        .setType(OperatorType.OPERATOR_TYPE_HUMAN_INDIVIDUAL)
                        .setOperatorPseudonym(
                                "a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8")
                        .setOperatorRole("DPO")
                        .setOperatorKeyFingerprint(ByteString.copyFrom(new byte[32]))
                        .build();
        Path s = tmp.resolve("s.pb");
        Path e = tmp.resolve("e.pb");
        Files.write(
                s,
                AiSessionStarted.newBuilder()
                        .setSessionId("sess-1")
                        .setStartedHlc(1000L)
                        .setOperator(op)
                        .build()
                        .toByteArray());
        Files.write(
                e,
                AiSessionEnded.newBuilder()
                        .setSessionId("sess-1")
                        .setReason(EndReason.NORMAL)
                        .setEndedHlc(2000L)
                        .build()
                        .toByteArray());

        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc =
                run(
                        new AiActAuditCommand(),
                        out,
                        err,
                        "--article",
                        "12.2a",
                        "--session-started",
                        s.toString(),
                        "--session-ended",
                        e.toString());
        assertEquals(0, rc, () -> "audit must pass, stdout=" + out + " stderr=" + err);
        assertTrue(out.toString().contains("Article 12.2(a)"));
        assertTrue(out.toString().contains("PASS"));
    }

    @Test
    void ai_act_audit_runs_12_4_when_biometric_event_supplied(@TempDir Path tmp) throws Exception {
        Path b = tmp.resolve("biometric.pb");
        Files.write(
                b,
                BiometricMatchEvent.newBuilder()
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
                        .setOutcome(MatchOutcome.MATCH_OUTCOME_NO_MATCH)
                        .setMatchThresholdUsed(0.85)
                        .setFinalDecision("NO_MATCH")
                        .setLegalBasis("Annex III §1(a)")
                        .setOperatorPurpose("border control")
                        .setHighRiskBiometric(true)
                        .setRealTimeInPublic(false)
                        .build()
                        .toByteArray());

        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc =
                run(
                        new AiActAuditCommand(),
                        out,
                        err,
                        "--article",
                        "12.4",
                        "--biometric-event",
                        b.toString());
        assertEquals(0, rc, () -> "audit must pass, stdout=" + out);
        assertTrue(out.toString().contains("Article 12.4"));
        assertTrue(out.toString().contains("PASS"));
    }

    @Test
    void ai_act_audit_all_combines_both_audits(@TempDir Path tmp) throws Exception {
        // Reuse: build session pair + biometric event quickly.
        OperatorIdentity op =
                OperatorIdentity.newBuilder()
                        .setType(OperatorType.OPERATOR_TYPE_HUMAN_INDIVIDUAL)
                        .setOperatorPseudonym(
                                "a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8")
                        .setOperatorRole("DPO")
                        .setOperatorKeyFingerprint(ByteString.copyFrom(new byte[32]))
                        .build();
        Path s = tmp.resolve("s.pb");
        Path e = tmp.resolve("e.pb");
        Path b = tmp.resolve("b.pb");
        Files.write(
                s,
                AiSessionStarted.newBuilder()
                        .setSessionId("sess-x")
                        .setStartedHlc(1000L)
                        .setOperator(op)
                        .build()
                        .toByteArray());
        Files.write(
                e,
                AiSessionEnded.newBuilder()
                        .setSessionId("sess-x")
                        .setReason(EndReason.NORMAL)
                        .setEndedHlc(2000L)
                        .build()
                        .toByteArray());
        Files.write(
                b,
                BiometricMatchEvent.newBuilder()
                        .setMatchSessionId("match-1")
                        .setMatchHlc(1715817600000L)
                        .setMatchPurpose("verification")
                        .setModelId("face-matcher-v2")
                        .setModelVersion("2.0.0")
                        .setModelVersionHash(ByteString.copyFrom(new byte[32]))
                        .setReferenceDatabaseEventHash(ByteString.copyFrom(new byte[32]))
                        .setReferenceDatabaseId("db")
                        .setReferenceDatabaseSnapshotHash(ByteString.copyFrom(new byte[32]))
                        .setInputTemplateHash(ByteString.copyFrom(new byte[32]))
                        .setInputModality("face")
                        .setInputCaptureDeviceId("cam-12")
                        .setOutcome(MatchOutcome.MATCH_OUTCOME_NO_MATCH)
                        .setMatchThresholdUsed(0.85)
                        .setFinalDecision("NO_MATCH")
                        .setLegalBasis("Annex III §1(a)")
                        .setOperatorPurpose("border control")
                        .setHighRiskBiometric(true)
                        .setRealTimeInPublic(false)
                        .build()
                        .toByteArray());

        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc =
                run(
                        new AiActAuditCommand(),
                        out,
                        err,
                        "--article",
                        "all",
                        "--session-started",
                        s.toString(),
                        "--session-ended",
                        e.toString(),
                        "--biometric-event",
                        b.toString());
        assertEquals(0, rc, () -> "audit all must pass, stdout=" + out);
        assertTrue(out.toString().contains("Article 12.2(a)"));
        assertTrue(out.toString().contains("Article 12.4"));
        assertTrue(out.toString().contains("All requested Article 12 audits PASS"));
    }

    @Test
    void ai_act_audit_with_no_inputs_returns_error() {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc = run(new AiActAuditCommand(), out, err, "--article", "all");
        assertEquals(1, rc, "no inputs should yield exit 1");
        assertTrue(out.toString().contains("No audit ran"));
    }

    @Test
    void biometric_audit_command_runs_standalone(@TempDir Path tmp) throws Exception {
        Path b = tmp.resolve("b.pb");
        Files.write(
                b,
                BiometricMatchEvent.newBuilder()
                        .setMatchSessionId("m-1")
                        .setMatchHlc(1715817600000L)
                        .setMatchPurpose("verification")
                        .setModelId("m")
                        .setModelVersion("1")
                        .setModelVersionHash(ByteString.copyFrom(new byte[32]))
                        .setReferenceDatabaseEventHash(ByteString.copyFrom(new byte[32]))
                        .setReferenceDatabaseId("db")
                        .setReferenceDatabaseSnapshotHash(ByteString.copyFrom(new byte[32]))
                        .setInputTemplateHash(ByteString.copyFrom(new byte[32]))
                        .setInputModality("face")
                        .setInputCaptureDeviceId("c")
                        .setOutcome(MatchOutcome.MATCH_OUTCOME_NO_MATCH)
                        .setFinalDecision("NO_MATCH")
                        .setHighRiskBiometric(true)
                        .build()
                        .toByteArray());

        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc = run(new BiometricAuditCommand(), out, err, "--event", b.toString());
        assertEquals(0, rc, () -> "standalone biometric-audit, stdout=" + out);
        assertTrue(out.toString().contains("verdict"));
    }
}
