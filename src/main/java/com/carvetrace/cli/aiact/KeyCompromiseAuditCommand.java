/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.verify.chain.EnvelopeStreamCodec;
import com.carvetrace.verify.compromise.KeyCompromisedEventVerifier;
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
 * {@code carvetrace ai-act key-compromise-audit} — runs the existing {@link
 * KeyCompromisedEventVerifier} on a chain (raw/events.proto envelope stream) and prints the
 * verdict.
 *
 * <h2>CARVETRACE.FORGEABILITY Phase F2 (2026-06-04) — surface the KeyCompromise enforcement.</h2>
 *
 * <p>{@link KeyCompromisedEventVerifier} (Phase D1 — enforce {@code KeyCompromisedEvent.reported_by
 * == envelope.producer_key_fingerprint}) had a 4/4 passing engine test suite but no prospect-facing
 * surface : no CLI verb ran it, no dashboard tile showed its verdict. F2 ships the verb. The
 * protocol-documented invariant at {@code key_compromised_event.proto:24-28} + {@code :56-60} —
 * "KeyCompromiseRegistry validates that reported_by matches the CarveEvent's
 * producer_key_fingerprint at append time" — is now re-enforceable on the READ path by any
 * prospect, via the CLI.
 *
 * <p>U1 equality-contract pattern : this command is a thin shim. It delegates wholesale to the
 * existing verifier ; the test in {@link com.carvetrace.cli.aiact.KeyCompromiseAuditCommandTest}
 * pins that the CLI verdict equals the engine verdict on the same chain.
 */
@Command(
        name = "key-compromise",
        aliases = {"key-compromise-audit"},
        description =
                "Audit a chain for KeyCompromisedEvent impersonation. Every KeyCompromisedEvent"
                        + " must carry reported_by == envelope.producer_key_fingerprint (the"
                        + " protocol-documented invariant at key_compromised_event.proto:56-60)."
                        + " A mismatch flags an attacker holding any producer key trying to"
                        + " publish a compromise declaration in another producer's name."
                        + " Inputs : --events (raw/events.proto from a bundle).",
        mixinStandardHelpOptions = true)
public final class KeyCompromiseAuditCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(
            names = "--events",
            required = true,
            description =
                    "Path to a raw/events.proto envelope stream (length-prefixed CarveEvent"
                            + " envelopes — exactly the file CarveTrace evidence bundles emit"
                            + " under raw/events.proto).")
    Path eventsPath;

    @Option(
            names = "--format",
            description = "Output format : text (default), json.",
            defaultValue = "text")
    String format;

    @Override
    public Integer call() throws Exception {
        PrintWriter out = spec.commandLine().getOut();

        byte[] stream = Files.readAllBytes(eventsPath);
        List<CarveEvent> events = EnvelopeStreamCodec.decodeAll(stream);

        // Delegate wholesale to the existing verifier. No re-derivation.
        KeyCompromisedEventVerifier.Result r =
                KeyCompromisedEventVerifier.verify(events.iterator());

        boolean ok = r.isVerified();
        if ("json".equalsIgnoreCase(format)) {
            if (r instanceof KeyCompromisedEventVerifier.Result.Verified v) {
                out.printf(
                        "{\"ok\":true,\"verdict\":\"VERIFIED\",\"eventsChecked\":%d,\"events\":%d}%n",
                        v.eventsChecked(), events.size());
            } else {
                KeyCompromisedEventVerifier.Result.Failed f =
                        (KeyCompromisedEventVerifier.Result.Failed) r;
                out.printf(
                        "{\"ok\":false,\"verdict\":\"FAILED\",\"eventIndex\":%d,"
                                + "\"reason\":\"%s\",\"events\":%d}%n",
                        f.eventIndex(), escapeJson(f.reason()), events.size());
            }
            return ok ? 0 : 2;
        }

        out.println("=== KeyCompromisedEvent impersonation audit ===");
        out.println("events     = " + events.size() + " envelope(s) walked");
        if (r instanceof KeyCompromisedEventVerifier.Result.Verified v) {
            out.println("verdict    = VERIFIED");
            out.println("events checked = " + v.eventsChecked());
            return 0;
        }
        KeyCompromisedEventVerifier.Result.Failed f = (KeyCompromisedEventVerifier.Result.Failed) r;
        out.println("verdict    = FAILED");
        out.println("at chain index = " + f.eventIndex());
        out.println("reason     = " + f.reason());
        return 2;
    }

    private static String escapeJson(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
