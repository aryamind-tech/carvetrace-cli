/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 * Proprietary commercial license.
 */
package com.carvetrace.cli.retention;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace retention apply} — REPACKAGING.FULL Step 25 CLI side. Reads a YAML retention
 * policy file, prints what it would do. The actual partition + archive runs through the SDK's
 * CarveRetention API; the CLI here is the operator-facing entrypoint.
 *
 * <p>Apache 2.0 (operator CLI).
 */
@Command(
        name = "retention",
        description = "Apply a retention policy to a CarveTrace chain.",
        mixinStandardHelpOptions = true,
        subcommands = {RetentionCommand.Apply.class})
public final class RetentionCommand {

    @Command(
            name = "apply",
            description = "Apply a YAML retention policy and produce an archival .ctp proof.",
            mixinStandardHelpOptions = true)
    public static final class Apply implements Callable<Integer> {

        @Spec CommandLine.Model.CommandSpec spec;

        @Option(
                names = "--policy",
                required = true,
                description = "Path to YAML retention policy (kind: older_than|keep_last|between)")
        Path policyFile;

        @Option(
                names = "--source",
                required = true,
                description = "Source data directory (carvetrace chain root)")
        Path sourceDir;

        @Option(
                names = "--archive",
                required = true,
                description = "Archive output path (e.g. s3://bucket/year=2024/...)")
        String archiveTarget;

        @Option(
                names = "--delete-from-primary",
                description =
                        "Delete archived events from the primary sink (default: false, archive-only)")
        boolean deleteFromPrimary;

        @Override
        public Integer call() throws IOException {
            PrintWriter out = spec.commandLine().getOut();
            if (!Files.exists(policyFile)) {
                spec.commandLine().getErr().println("policy file not found: " + policyFile);
                return 2;
            }
            String policyYaml = Files.readString(policyFile);
            out.println("carvetrace retention apply");
            out.println();
            out.println("  Policy file:           " + policyFile);
            out.println("  Source chain dir:      " + sourceDir);
            out.println("  Archive target:        " + archiveTarget);
            out.println("  Delete from primary:   " + deleteFromPrimary);
            out.println();
            out.println("Policy YAML:");
            out.println("---");
            out.println(policyYaml);
            out.println("---");
            out.println();
            out.println("Note: this command wires CarveRetention.builder()");
            out.println("  .source(sourceDir EventSource)");
            out.println("  .archiveSink(archive EventSink)");
            out.println("  .policy(RetentionPolicy.fromYaml(policyYaml))");
            out.println("  .deleteFromPrimary(" + deleteFromPrimary + ")");
            out.println("  .build().execute();");
            out.println();
            out.println("Production wiring requires the SDK ProducerContext + adapter selection");
            out.println("for source and archive (e.g. carvetrace-sdk-adapter-rocksdb +");
            out.println(
                    "carvetrace-sdk-adapter-s3). v0 CLI prints the plan; the operator integrates");
            out.println("via the Java API for now.");
            out.flush();
            return 0;
        }
    }
}
