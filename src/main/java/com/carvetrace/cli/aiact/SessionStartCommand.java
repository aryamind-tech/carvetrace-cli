/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.protocol.ai.proto.AiSessionEvent;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;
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
 * {@code carvetrace session start} — emit a signed AiSessionStarted with optional OperatorIdentity.
 * Article 12.2(a) operator-identification emission counterpart of Prompt 08.
 */
@Command(
        name = "session-start",
        description =
                "Emit a signed AiSessionStarted event with optional OperatorIdentity (Article"
                        + " 12.2(a)). Use --operator-pseudonym to bind an operator.",
        mixinStandardHelpOptions = true)
public final class SessionStartCommand implements Callable<Integer> {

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

    @Option(names = "--model-id", required = true)
    String modelId;

    @Option(
            names = "--model-version-hash",
            defaultValue = "",
            description = "Hex SHA-256 of model artefact (32 bytes / 64 hex chars).")
    String modelVersionHash;

    @Option(names = "--expected-end-hlc", defaultValue = "0")
    long expectedEndHlc;

    @Option(
            names = "--operator-pseudonym",
            defaultValue = "",
            description = "64-char hex pseudonym (HMAC-SHA-256, never PII).")
    String operatorPseudonym;

    @Option(
            names = "--operator-type",
            defaultValue = "HUMAN_INDIVIDUAL",
            description = "HUMAN_INDIVIDUAL | DEPARTMENT | AUTOMATED_SYSTEM | EXTERNAL_AUDITOR")
    String operatorType;

    @Option(names = "--operator-org-id", defaultValue = "")
    String operatorOrgId;

    @Option(names = "--operator-department", defaultValue = "")
    String operatorDepartment;

    @Option(names = "--operator-role", defaultValue = "")
    String operatorRole;

    @Option(names = "--auth-method", defaultValue = "")
    String authMethod;

    @Override
    public Integer call() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();
        try {
            byte[] modelHash = AiActWriteSupport.hexDecode(modelVersionHash);
            AiSessionStarted.Builder b =
                    AiSessionStarted.newBuilder()
                            .setSessionId(sessionId)
                            .setModelId(modelId)
                            .setStartedHlc(System.currentTimeMillis())
                            .setExpectedEndHlc(expectedEndHlc);
            if (modelHash.length == 32) {
                b.setModelVersionHash(ByteString.copyFrom(modelHash));
            }
            if (!operatorPseudonym.isEmpty()) {
                OperatorIdentity op =
                        OperatorIdentity.newBuilder()
                                .setType(OperatorType.valueOf("OPERATOR_TYPE_" + operatorType))
                                .setOperatorPseudonym(operatorPseudonym)
                                .setOperatorOrgId(operatorOrgId)
                                .setOperatorDepartment(operatorDepartment)
                                .setOperatorRole(operatorRole)
                                .setAuthMethod(authMethod)
                                .build();
                b.setOperator(op);
            }
            AiSessionEvent envelope = AiSessionEvent.newBuilder().setStarted(b.build()).build();
            try (RocksDbProducerContext ctx =
                    AiActWriteSupport.openWriter(producerId, shardId, carveData, signingKey)) {
                WriteResult res =
                        ctx.writeEvent(
                                envelope.toByteArray(),
                                "ai.session.started",
                                LifecycleSchemaHashes.AI_SESSION_EVENT,
                                List.of());
                out.println("AiSessionStarted written : hash=" + res.eventHash().toHex());
                return 0;
            }
        } catch (Exception e) {
            err.println("session-start failed: " + e.getMessage());
            return 3;
        }
    }
}
