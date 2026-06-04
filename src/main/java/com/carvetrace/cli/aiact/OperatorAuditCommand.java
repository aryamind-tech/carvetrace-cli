/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.protocol.ai.proto.AiSessionEnded;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.verify.chain.EnvelopeStreamCodec;
import com.carvetrace.verify.operator.OperatorSessionAudit;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace operator-audit} — audits an {@link AiSessionStarted} / {@link AiSessionEnded}
 * pair RESOLVED FROM A SIGNED CHAIN against Article 12.2(a) operator identification obligations.
 *
 * <h2>CARVETRACE.FORGEABILITY Phase N1 (2026-06-04) — chain-resolved only</h2>
 *
 * <p>The pre-N1 CLI accepted two caller-provided proto file paths ({@code --started s.pb --ended
 * e.pb}). Although the proto-level checks ran, there was NO cross-check that the pair actually
 * belonged to the same chain-signed session : an attacker could pair an honest started from
 * producer X with a forged ended from producer Y (or an unrelated one), and the verdict came back
 * PASS. Phase D2 added {@link OperatorSessionAudit#auditFromChain} but the CLI still routed through
 * the legacy file-pair entry — a demo-able vulnerability surfaced by the FINAL_AUDIT (2026-06-04,
 * N1 finding).
 *
 * <p>N1 removes the bypass. The CLI no longer accepts loose started/ended file paths ; it now
 * requires {@code --events <raw/events.proto>} (a length-prefixed envelope stream — exactly the
 * {@code raw/events.proto} file inside a CarveTrace evidence bundle) and {@code --session-id <id>}.
 * The command walks the chain, resolves the pair by session_id, asserts both halves are signed by
 * the same producer with start.hlc &lt; end.hlc, then runs the proto-level audit. The file-pair
 * surface is GONE — there is no remaining caller-trust path through this command.
 */
@Command(
        name = "operator-session",
        aliases = {"operator-audit"},
        description =
                "Audit a session start/end pair RESOLVED FROM A SIGNED CHAIN for"
                        + " operator-session integrity."
                        + " Inputs : --events (raw/events.proto from a bundle) + --session-id."
                        + " The chain-resolved path enforces producer-fingerprint match and"
                        + " HLC ordering ; the legacy file-pair surface was removed in N1.",
        mixinStandardHelpOptions = true)
public final class OperatorAuditCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(
            names = "--events",
            required = true,
            description =
                    "Path to a raw/events.proto envelope stream (length-prefixed CarveEvent"
                            + " envelopes — exactly the file CarveTrace evidence bundles emit"
                            + " under raw/events.proto). The command walks this stream to"
                            + " resolve the session pair by session_id and cross-check both"
                            + " halves' producer_key_fingerprint.")
    Path eventsPath;

    @Option(
            names = "--session-id",
            required = true,
            description = "The session_id to resolve on the chain (matches both halves).")
    String sessionId;

    @Option(
            names = "--permissive",
            description =
                    "Downgrade missing-operator from a failure to a warning (legacy sessions"
                            + " emitted before operator identification was wired). Note : the"
                            + " three chain-resolution checks (SESSION_PAIR_RESOLVED /"
                            + " PRODUCER_MATCH / HLC_ORDER) are NEVER permissive — they are"
                            + " authentication-grade and always fail loudly.")
    boolean permissive;

    @Override
    public Integer call() throws Exception {
        PrintWriter out = spec.commandLine().getOut();

        byte[] stream = Files.readAllBytes(eventsPath);
        List<CarveEvent> events = EnvelopeStreamCodec.decodeAll(stream);

        OperatorSessionAudit.Verdict v =
                OperatorSessionAudit.auditFromChain(events.iterator(), sessionId, !permissive);

        out.println("session_id = " + sessionId);
        out.println("events     = " + events.size() + " envelope(s) walked");
        out.println("verdict    = " + (v.ok() ? "PASS" : "FAIL"));
        out.println("summary    = " + v.summary());
        out.println();
        for (OperatorSessionAudit.Finding f : v.findings()) {
            out.printf("  [%s] %s : %s%n", f.ok() ? "OK" : "  ", f.item(), f.detail());
        }
        return v.ok() ? 0 : 2;
    }
}
