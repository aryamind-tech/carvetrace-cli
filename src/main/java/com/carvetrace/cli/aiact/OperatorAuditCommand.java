/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.protocol.ai.proto.AiSessionEnded;
import com.carvetrace.protocol.ai.proto.AiSessionEvent;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;
import com.carvetrace.verify.operator.OperatorSessionAudit;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace operator-audit} — audits a serialised {@link AiSessionStarted} + {@link
 * AiSessionEnded} pair (or a single {@link AiSessionEvent} oneof) against Article 12.2(a) operator
 * identification obligations.
 *
 * <p>Use cases :
 *
 * <ul>
 *   <li>Pipeline gate : assert every emitted session carries an operator before merge / deploy
 *   <li>Compliance check : auditor verifies a sample of sessions against Article 12.2(a)
 * </ul>
 */
@Command(
        name = "operator-audit",
        description =
                "Audit a serialised AiSessionStarted + AiSessionEnded pair for"
                        + " Article 12.2(a) operator identification compliance.",
        mixinStandardHelpOptions = true)
public final class OperatorAuditCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(
            names = "--started",
            required = true,
            description =
                    "Path to a serialised AiSessionStarted or AiSessionEvent (oneof started)"
                            + " proto file.")
    Path startedPath;

    @Option(
            names = "--ended",
            required = true,
            description =
                    "Path to a serialised AiSessionEnded or AiSessionEvent (oneof ended)"
                            + " proto file.")
    Path endedPath;

    @Option(
            names = "--permissive",
            description =
                    "Downgrade missing-operator from a failure to a warning (legacy sessions"
                            + " emitted before operator identification was wired).")
    boolean permissive;

    @Override
    public Integer call() throws Exception {
        PrintWriter out = spec.commandLine().getOut();

        AiSessionStarted started = readStarted(startedPath);
        AiSessionEnded ended = readEnded(endedPath);

        OperatorSessionAudit.Verdict v =
                permissive
                        ? OperatorSessionAudit.auditPermissive(started, ended)
                        : OperatorSessionAudit.audit(started, ended);

        out.println("session_id = " + started.getSessionId());
        out.println("verdict    = " + (v.ok() ? "PASS" : "FAIL"));
        out.println("summary    = " + v.summary());
        out.println();
        for (OperatorSessionAudit.Finding f : v.findings()) {
            out.printf("  [%s] %s : %s%n", f.ok() ? "OK" : "  ", f.item(), f.detail());
        }
        return v.ok() ? 0 : 2;
    }

    private static AiSessionStarted readStarted(Path p) throws Exception {
        byte[] bytes = Files.readAllBytes(p);
        // Try AiSessionEvent oneof first (operator workflow tends to emit the wrapper).
        try {
            AiSessionEvent evt = AiSessionEvent.parseFrom(bytes);
            if (evt.getEventCase() == AiSessionEvent.EventCase.STARTED) {
                return evt.getStarted();
            }
        } catch (Exception ignored) {
            // fall through to direct parse
        }
        return AiSessionStarted.parseFrom(bytes);
    }

    private static AiSessionEnded readEnded(Path p) throws Exception {
        byte[] bytes = Files.readAllBytes(p);
        try {
            AiSessionEvent evt = AiSessionEvent.parseFrom(bytes);
            if (evt.getEventCase() == AiSessionEvent.EventCase.ENDED) {
                return evt.getEnded();
            }
        } catch (Exception ignored) {
            // fall through to direct parse
        }
        return AiSessionEnded.parseFrom(bytes);
    }
}
