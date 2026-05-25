/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.protocol.ai.proto.AiSessionEnded;
import com.carvetrace.protocol.ai.proto.AiSessionEvent;
import com.carvetrace.protocol.ai.proto.EndReason;
import com.carvetrace.protocol.ai.proto.OperatorHandover;
import com.carvetrace.protocol.ai.proto.OperatorIdentity;
import com.carvetrace.protocol.ai.proto.OperatorType;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.protocol.producer.WriteResult;
import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
import com.google.protobuf.ByteString;
import java.io.PrintWriter;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace session-handover} — emit a final AiSessionEnded that carries a mid-session
 * OperatorHandover (shift change / escalation / delegation). For long-running sessions where the
 * operator at the end differs from the operator at the start.
 */
@Command(
        name = "session-handover",
        description =
                "Emit a signed AiSessionEnded that records a mid-session OperatorHandover"
                        + " (shift change / escalation / delegation).",
        mixinStandardHelpOptions = true)
public final class SessionHandoverCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(names = "--carve-data", required = true)
    Path carveData;

    @Option(names = "--producer-id", defaultValue = "default")
    String producerId;

    @Option(names = "--shard-id", defaultValue = "0")
    int shardId;

    @Option(names = "--signing-key", required = true)
    Path signingKey;

    @Option(names = "--session-id", required = true)
    String sessionId;

    @Option(names = "--session-start-hash", required = true)
    String sessionStartHash;

    @Option(names = "--from-operator-pseudonym", required = true)
    String fromPseudonym;

    @Option(names = "--from-operator-role", defaultValue = "")
    String fromRole;

    @Option(names = "--to-operator-pseudonym", required = true)
    String toPseudonym;

    @Option(names = "--to-operator-role", defaultValue = "")
    String toRole;

    @Option(
            names = "--reason",
            defaultValue = "shift_change",
            description = "shift_change | escalation | delegation")
    String reason;

    @Option(
            names = "--handover-hlc",
            defaultValue = "0",
            description = "Timestamp of handover ; defaults to now.")
    long handoverHlc;

    @Option(names = "--end-reason", defaultValue = "NORMAL")
    String endReason;

    @Option(names = "--inference-count", defaultValue = "0")
    long inferenceCount;

    @Override
    public Integer call() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();
        try {
            byte[] startHash = AiActWriteSupport.hexDecode(sessionStartHash);
            if (startHash.length != 32) {
                err.println("--session-start-hash must be 32 bytes");
                return 3;
            }
            long now = System.currentTimeMillis();
            OperatorIdentity from =
                    OperatorIdentity.newBuilder()
                            .setType(OperatorType.OPERATOR_TYPE_HUMAN_INDIVIDUAL)
                            .setOperatorPseudonym(fromPseudonym)
                            .setOperatorRole(fromRole)
                            .build();
            OperatorIdentity to =
                    OperatorIdentity.newBuilder()
                            .setType(OperatorType.OPERATOR_TYPE_HUMAN_INDIVIDUAL)
                            .setOperatorPseudonym(toPseudonym)
                            .setOperatorRole(toRole)
                            .build();
            OperatorHandover handover =
                    OperatorHandover.newBuilder()
                            .setHandoverHlc(handoverHlc == 0 ? now : handoverHlc)
                            .setFromOperator(from)
                            .setToOperator(to)
                            .setReason(reason)
                            .build();
            AiSessionEnded ended =
                    AiSessionEnded.newBuilder()
                            .setSessionId(sessionId)
                            .setSessionStartHash(ByteString.copyFrom(startHash))
                            .setReason(EndReason.valueOf(endReason))
                            .setEndedHlc(now)
                            .setInferenceCount(inferenceCount)
                            .setFinalOperator(to)
                            .addHandovers(handover)
                            .build();
            AiSessionEvent envelope = AiSessionEvent.newBuilder().setEnded(ended).build();
            try (RocksDbProducerContext ctx =
                    AiActWriteSupport.openWriter(producerId, shardId, carveData, signingKey)) {
                WriteResult res =
                        ctx.writeEvent(
                                envelope.toByteArray(),
                                "ai.session.ended",
                                LifecycleSchemaHashes.AI_SESSION_EVENT,
                                List.of());
                out.println(
                        "AiSessionEnded (with handover) written : hash=" + res.eventHash().toHex());
                return 0;
            }
        } catch (Exception e) {
            err.println("session-handover failed: " + e.getMessage());
            return 3;
        }
    }
}
