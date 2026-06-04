/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.protocol.ai.proto.BiometricMatchEvent;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.verify.biometric.BiometricMatchAudit;
import com.carvetrace.verify.chain.EnvelopeStreamCodec;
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
 * <h2>CARVETRACE.FORGEABILITY Phase N1 (2026-06-04) — chain-resolved 12.2(a)</h2>
 *
 * <p>The pre-N1 dispatcher routed Article 12.2(a) through the legacy file-pair audit, accepting two
 * caller-paired session protos with no chain cross-check (the demo-able vulnerability the
 * FINAL_AUDIT flagged). N1 replaces that path with the {@link OperatorSessionAudit#auditFromChain}
 * surface : the 12.2(a) audit now requires {@code --events <raw/events.proto>} + {@code
 * --session-id <id>}, walks the signed chain, asserts both halves come from the same producer with
 * start.hlc &lt; end.hlc, then runs the proto-level audit on the resolved pair. There is no
 * remaining caller-trust path through this command for Article 12.2(a).
 *
 * <h2>Examples</h2>
 *
 * <pre>{@code
 * # Audit Article 12.2(a) operator identification on a real chain
 * carvetrace ai-act audit --article 12.2a \
 *     --events bundle/raw/events.proto --session-id sess-2026-06-04
 *
 * # Audit Article 12.4 biometric match
 * carvetrace ai-act audit --article 12.4 --biometric-event match.pb
 *
 * # Audit both — supply chain + session_id AND a biometric file
 * carvetrace ai-act audit --article all \
 *     --events bundle/raw/events.proto --session-id sess-2026-06-04 \
 *     --biometric-event match.pb
 * }</pre>
 */
@Command(
        name = "coverage",
        aliases = {"audit"},
        description =
                "Unified evidence-coverage audit dispatcher. Operator-session integrity +"
                        + " biometric-match provenance in v1 ; other capabilities run via the"
                        + " per-event audits + the audit-trail supplement. As of N1, operator-"
                        + " session integrity is chain-resolved only.",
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
            names = "--events",
            description =
                    "Path to a raw/events.proto envelope stream — required for Article 12.2(a)"
                            + " (N1 chain-resolved). The 12.2(a) audit walks this chain to"
                            + " resolve the session pair by session_id and cross-check both"
                            + " halves' producer_key_fingerprint.")
    Path eventsPath;

    @Option(
            names = "--session-id",
            description = "session_id to resolve on the chain (required for 12.2a).")
    String sessionId;

    @Option(
            names = "--biometric-event",
            description = "Path to a serialised BiometricMatchEvent proto (for 12.4).")
    Path biometricEventPath;

    @Option(
            names = "--permissive",
            description =
                    "Apply Article 12.2(a) permissive audit (warns rather than fails when"
                            + " operator is absent). Note : the three N1 chain-resolution checks"
                            + " (SESSION_PAIR_RESOLVED / PRODUCER_MATCH / HLC_ORDER) are"
                            + " authentication-grade and always fail loudly regardless of this"
                            + " flag.")
    boolean permissive;

    @Override
    public Integer call() throws Exception {
        PrintWriter out = spec.commandLine().getOut();
        List<String> failures = new ArrayList<>();
        boolean ranSomething = false;

        if (matches("12.2a") || matches("all")) {
            if (eventsPath == null || sessionId == null) {
                if (matches("12.2a")) {
                    out.println(
                            "Article 12.2(a) audit (N1 chain-resolved) requires --events"
                                    + " <raw/events.proto> AND --session-id <id>.");
                    return 1;
                }
            } else {
                ranSomething = true;
                byte[] stream = Files.readAllBytes(eventsPath);
                List<CarveEvent> events = EnvelopeStreamCodec.decodeAll(stream);
                OperatorSessionAudit.Verdict v =
                        OperatorSessionAudit.auditFromChain(
                                events.iterator(), sessionId, !permissive);
                out.println("=== Article 12.2(a) — Operator identification (chain-resolved) ===");
                out.println("session_id = " + sessionId);
                out.println("events     = " + events.size() + " envelope(s) walked");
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
                    "No audit ran : supply --events + --session-id (12.2a chain-resolved) or"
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
}
