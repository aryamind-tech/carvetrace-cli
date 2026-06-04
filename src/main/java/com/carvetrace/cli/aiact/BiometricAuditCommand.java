/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.protocol.ai.proto.BiometricMatchEvent;
import com.carvetrace.verify.biometric.BiometricMatchAudit;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace biometric-audit} — audits a serialised {@link BiometricMatchEvent} against AI
 * Act Article 12.4 obligations (period of use, reference DB, input data, human oversight, privacy
 * template hash shape, real-time-in-public flag).
 *
 * <h2>Example</h2>
 *
 * <pre>{@code
 * carvetrace biometric-audit --event /path/to/BiometricMatchEvent.pb
 * }</pre>
 */
@Command(
        name = "biometric-match",
        aliases = {"biometric-audit"},
        description =
                "Audit a serialised BiometricMatchEvent for biometric-match provenance"
                        + " (6 typed checks).",
        mixinStandardHelpOptions = true)
public final class BiometricAuditCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(
            names = "--event",
            required = true,
            description = "Path to a serialised BiometricMatchEvent proto file.")
    Path eventPath;

    @Override
    public Integer call() throws Exception {
        PrintWriter out = spec.commandLine().getOut();
        byte[] bytes = Files.readAllBytes(eventPath);
        BiometricMatchEvent event = BiometricMatchEvent.parseFrom(bytes);
        BiometricMatchAudit.Verdict v = BiometricMatchAudit.audit(event);

        out.println("match_session_id = " + event.getMatchSessionId());
        out.println("verdict          = " + (v.ok() ? "PASS" : "FAIL"));
        out.println("summary          = " + v.summary());
        out.println();
        for (BiometricMatchAudit.Finding f : v.findings()) {
            out.printf("  [%s] %s : %s%n", f.ok() ? "OK" : "  ", f.item(), f.detail());
        }
        return v.ok() ? 0 : 2;
    }
}
