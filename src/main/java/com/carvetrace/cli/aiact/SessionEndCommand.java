/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.protocol.ai.proto.AiSessionEnded;
import com.carvetrace.protocol.ai.proto.AiSessionEvent;
import com.carvetrace.protocol.ai.proto.EndReason;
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

/** {@code carvetrace session-end} — emit a signed AiSessionEnded with optional final operator. */
@Command(
        name = "session-end",
        description = "Emit a signed AiSessionEnded event (operator-session-integrity).",
        mixinStandardHelpOptions = true)
public final class SessionEndCommand implements Callable<Integer> {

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

    @Option(
            names = "--session-start-hash",
            required = true,
            description = "Hex SHA-256 of the matching AiSessionStarted (32 bytes / 64 hex chars).")
    String sessionStartHash;

    @Option(
            names = "--reason",
            defaultValue = "NORMAL",
            description = "NORMAL | TIMEOUT | OPERATOR_ABORT | ERROR")
    String reason;

    @Option(names = "--inference-count", defaultValue = "0")
    long inferenceCount;

    @Option(names = "--final-operator-pseudonym", defaultValue = "")
    String finalOperatorPseudonym;

    @Option(names = "--final-operator-type", defaultValue = "HUMAN_INDIVIDUAL")
    String finalOperatorType;

    @Option(names = "--final-operator-role", defaultValue = "")
    String finalOperatorRole;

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
            AiSessionEnded.Builder b =
                    AiSessionEnded.newBuilder()
                            .setSessionId(sessionId)
                            .setSessionStartHash(ByteString.copyFrom(startHash))
                            .setReason(EndReason.valueOf(reason))
                            .setEndedHlc(System.currentTimeMillis())
                            .setInferenceCount(inferenceCount);
            if (!finalOperatorPseudonym.isEmpty()) {
                b.setFinalOperator(
                        OperatorIdentity.newBuilder()
                                .setType(OperatorType.valueOf("OPERATOR_TYPE_" + finalOperatorType))
                                .setOperatorPseudonym(finalOperatorPseudonym)
                                .setOperatorRole(finalOperatorRole)
                                .build());
            }
            AiSessionEvent envelope = AiSessionEvent.newBuilder().setEnded(b.build()).build();
            try (RocksDbProducerContext ctx =
                    AiActWriteSupport.openWriter(producerId, shardId, carveData, signingKey)) {
                WriteResult res =
                        ctx.writeEvent(
                                envelope.toByteArray(),
                                "ai.session.ended",
                                LifecycleSchemaHashes.AI_SESSION_EVENT,
                                List.of());
                out.println("AiSessionEnded written : hash=" + res.eventHash().toHex());
                return 0;
            }
        } catch (Exception e) {
            err.println("session-end failed: " + e.getMessage());
            return 3;
        }
    }
}
