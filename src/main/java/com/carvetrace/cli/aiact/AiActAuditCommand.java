/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.protocol.ai.proto.AiSessionEnded;
import com.carvetrace.protocol.ai.proto.AiSessionEvent;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;
import com.carvetrace.protocol.ai.proto.BiometricMatchEvent;
import com.carvetrace.verify.biometric.BiometricMatchAudit;
import com.carvetrace.verify.operator.OperatorSessionAudit;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace ai-act audit} — unified audit dispatcher for Article 12 obligations.
 *
 * <p>v1 scope : covers Article 12.2(a) operator-identification + Article 12.4 biometric. Article
 * 12.2(b)/(c)/(d) and 12.1/12.3 chain-walk audits are deferred to the per-event audit commands +
 * the Annex IV supplement renderer.
 *
 * <h2>Examples</h2>
 *
 * <pre>{@code
 * # Audit Article 12.2(a) operator identification for a single session
 * carvetrace ai-act audit --article 12.2a \
 *     --session-started s.pb --session-ended e.pb
 *
 * # Audit Article 12.4 biometric match
 * carvetrace ai-act audit --article 12.4 --biometric-event match.pb
 *
 * # Audit both
 * carvetrace ai-act audit --article all \
 *     --session-started s.pb --session-ended e.pb \
 *     --biometric-event match.pb
 * }</pre>
 */
@Command(
        name = "audit",
        description =
                "Unified AI Act Article 12 audit dispatcher. Article 12.2(a) + 12.4 in v1 ;"
                        + " 12.1 / 12.2(b)(c)(d) / 12.3 deferred to per-event audits + Annex IV"
                        + " supplement.",
        mixinStandardHelpOptions = true)
public final class AiActAuditCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(
            names = "--article",
            defaultValue = "all",
            description =
                    "Which article to audit : all, 12.2a (operator), 12.4 (biometric). Default:"
                            + " all.")
    String article;

    @Option(
            names = "--session-started",
            description = "Path to a serialised AiSessionStarted proto (for 12.2a).")
    Path sessionStartedPath;

    @Option(
            names = "--session-ended",
            description = "Path to a serialised AiSessionEnded proto (for 12.2a).")
    Path sessionEndedPath;

    @Option(
            names = "--biometric-event",
            description = "Path to a serialised BiometricMatchEvent proto (for 12.4).")
    Path biometricEventPath;

    @Option(
            names = "--permissive",
            description =
                    "Apply Article 12.2(a) permissive audit (warns rather than fails when"
                            + " operator is absent).")
    boolean permissive;

    @Override
    public Integer call() throws Exception {
        PrintWriter out = spec.commandLine().getOut();
        List<String> failures = new ArrayList<>();
        boolean ranSomething = false;

        if (matches("12.2a") || matches("all")) {
            if (sessionStartedPath == null || sessionEndedPath == null) {
                if (matches("12.2a")) {
                    out.println(
                            "Article 12.2(a) audit requires --session-started + --session-ended.");
                    return 1;
                }
            } else {
                ranSomething = true;
                AiSessionStarted started = readStarted(sessionStartedPath);
                AiSessionEnded ended = readEnded(sessionEndedPath);
                OperatorSessionAudit.Verdict v =
                        permissive
                                ? OperatorSessionAudit.auditPermissive(started, ended)
                                : OperatorSessionAudit.audit(started, ended);
                out.println("=== Article 12.2(a) — Operator identification ===");
                out.println("session_id = " + started.getSessionId());
                out.println("verdict    = " + (v.ok() ? "PASS" : "FAIL"));
                out.println("summary    = " + v.summary());
                for (OperatorSessionAudit.Finding f : v.findings()) {
                    out.printf("  [%s] %s : %s%n", f.ok() ? "OK" : "  ", f.item(), f.detail());
                }
                out.println();
                if (!v.ok()) {
                    failures.add("Article 12.2(a)");
                }
            }
        }

        if (matches("12.4") || matches("all")) {
            if (biometricEventPath == null) {
                if (matches("12.4")) {
                    out.println("Article 12.4 audit requires --biometric-event.");
                    return 1;
                }
            } else {
                ranSomething = true;
                BiometricMatchEvent event =
                        BiometricMatchEvent.parseFrom(Files.readAllBytes(biometricEventPath));
                BiometricMatchAudit.Verdict v = BiometricMatchAudit.audit(event);
                out.println("=== Article 12.4 — Biometric match ===");
                out.println("match_session_id = " + event.getMatchSessionId());
                out.println("verdict          = " + (v.ok() ? "PASS" : "FAIL"));
                out.println("summary          = " + v.summary());
                for (BiometricMatchAudit.Finding f : v.findings()) {
                    out.printf("  [%s] %s : %s%n", f.ok() ? "OK" : "  ", f.item(), f.detail());
                }
                out.println();
                if (!v.ok()) {
                    failures.add("Article 12.4");
                }
            }
        }

        if (!ranSomething) {
            out.println(
                    "No audit ran : supply --session-started / --session-ended (12.2a) or"
                            + " --biometric-event (12.4).");
            return 1;
        }

        if (failures.isEmpty()) {
            out.println(">>> All requested Article 12 audits PASS.");
            return 0;
        }
        out.println(">>> Audit failures : " + String.join(", ", failures));
        return 2;
    }

    private boolean matches(String target) {
        return article.equalsIgnoreCase(target);
    }

    private static AiSessionStarted readStarted(Path p) throws Exception {
        byte[] bytes = Files.readAllBytes(p);
        try {
            AiSessionEvent evt = AiSessionEvent.parseFrom(bytes);
            if (evt.getEventCase() == AiSessionEvent.EventCase.STARTED) {
                return evt.getStarted();
            }
        } catch (Exception ignored) {
            // fall through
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
            // fall through
        }
        return AiSessionEnded.parseFrom(bytes);
    }
}
