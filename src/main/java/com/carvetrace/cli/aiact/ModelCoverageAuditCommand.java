/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.verify.chain.EnvelopeStreamCodec;
import com.carvetrace.verify.model.ModelRegistrationCoverageAudit;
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
 * {@code carvetrace ai-act model-coverage-audit} — runs the existing {@link
 * ModelRegistrationCoverageAudit} on a chain (raw/events.proto envelope stream) and prints the
 * verdict.
 *
 * <h2>CARVETRACE.FORGEABILITY Phase F1 (2026-06-04) — surface the model-provenance audit.</h2>
 *
 * <p>{@code ModelRegistrationCoverageAudit} (the "Annex IV model registered before inference"
 * proof) had a 7/7 passing engine test suite but no prospect-facing surface : there was no CLI verb
 * that ran it, no dashboard tile that showed its verdict. F1 ships the verb. The command is a thin
 * shim — it materialises the envelope stream and delegates wholesale to the existing audit ; no
 * logic is reimplemented in the CLI layer. The U1 equality-contract pattern : the verdict at this
 * surface is byte-identical to the engine's verdict on the same chain.
 */
@Command(
        name = "model-provenance",
        aliases = {"model-coverage-audit"},
        description =
                "Audit a chain for \"model registered before inference\" coverage."
                        + " For every AiInferenceEvent + BiasMonitoringEvent on the chain, the"
                        + " audit resolves model_version_hash against a prior ModelRegistrationEvent"
                        + " (HLC-precedence-gated). A dangling reference, a reference to a later"
                        + " registration, or a wrong-type referent → GAP. Inputs : --events"
                        + " (raw/events.proto from a bundle).",
        mixinStandardHelpOptions = true)
public final class ModelCoverageAuditCommand implements Callable<Integer> {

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

        // Delegate wholesale to the existing audit. No re-derivation.
        ModelRegistrationCoverageAudit.Verdict v =
                ModelRegistrationCoverageAudit.audit(events.iterator());

        if ("json".equalsIgnoreCase(format)) {
            out.printf(
                    "{\"ok\":%s,\"summary\":\"%s\",\"inferenceEventsObserved\":%d,"
                            + "\"inferenceEventsResolved\":%d,"
                            + "\"biasEventsObserved\":%d,"
                            + "\"biasEventsResolved\":%d,"
                            + "\"events\":%d}%n",
                    v.ok(),
                    escapeJson(v.summary()),
                    v.inferenceEventsObserved(),
                    v.inferenceEventsResolved(),
                    v.biasEventsObserved(),
                    v.biasEventsResolved(),
                    events.size());
            return v.ok() ? 0 : 2;
        }

        out.println(
                "=== model-provenance — model registered before inference (precedence-gated) ===");
        out.println("events     = " + events.size() + " envelope(s) walked");
        out.println("verdict    = " + (v.ok() ? "PASS" : "FAIL"));
        out.println("summary    = " + v.summary());
        out.printf(
                "  inference : %d resolved / %d observed%n",
                v.inferenceEventsResolved(), v.inferenceEventsObserved());
        out.printf(
                "  bias      : %d resolved / %d observed%n",
                v.biasEventsResolved(), v.biasEventsObserved());
        out.println();
        for (ModelRegistrationCoverageAudit.Finding f : v.findings()) {
            out.printf("  [%s] %s : %s%n", f.ok() ? "OK" : "  ", f.item(), f.detail());
        }
        return v.ok() ? 0 : 2;
    }

    private static String escapeJson(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
