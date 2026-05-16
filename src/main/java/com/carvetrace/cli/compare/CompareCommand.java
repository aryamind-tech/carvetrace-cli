/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 *
 * This file is part of Carvetrace commercial software.
 * Use is governed by the proprietary license at the repository root
 * (see LICENSE file). Commercial license terms apply.
 *
 * Unauthorized copying, distribution, modification, or use of this
 * file, via any medium, is strictly prohibited.
 */
package com.carvetrace.cli.compare;

import com.carvetrace.verify.comparison.ComparisonEngine;
import com.carvetrace.verify.comparison.ComparisonReport;
import com.carvetrace.verify.comparison.ComparisonReport.PartitionStats;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace compare} — migration verification: compare two {@code .ctp} streams for
 * proof-level equivalence (per SPEC_DECISIONS.md D30).
 *
 * <p>Exit codes:
 *
 * <ul>
 *   <li>{@code 0} — both proofs verify and the comparison reports {@code EQUIVALENT}.
 *   <li>{@code 1} — comparison ran and reported any non-equivalent outcome ({@code
 *       SOURCE_HAS_MORE}, {@code TARGET_HAS_MORE}, {@code EVENTS_DIFFER}, {@code
 *       ORDERING_VIOLATED}, {@code INTEGRITY_FAILED}, {@code MULTIPLE_ISSUES}).
 *   <li>{@code 2} — usage error (missing required argument, bad path).
 *   <li>{@code 3} — file error (read failure, etc.).
 * </ul>
 */
@Command(
        name = "compare",
        description =
                "Compare two .ctp streams for equivalence (migration verification). "
                        + "Exit 0 = EQUIVALENT, 1 = any non-equivalent outcome.",
        mixinStandardHelpOptions = true)
public final class CompareCommand implements Callable<Integer> {

    /** Standard exit codes — same conventions as {@code carvetrace-verify}. */
    public static final int EXIT_EQUIVALENT = 0;

    public static final int EXIT_DIFFERS = 1;
    public static final int EXIT_USAGE = 2;
    public static final int EXIT_FILE = 3;

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(names = "--source", required = true, description = "Path to source .ctp file.")
    Path source;

    @Option(names = "--target", required = true, description = "Path to target .ctp file.")
    Path target;

    @Option(
            names = "--report",
            description =
                    "Output JSON report path. If omitted, the one-line summary is printed to "
                            + "stdout instead.")
    Path reportPath;

    @Override
    public Integer call() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();

        if (!Files.isRegularFile(source)) {
            err.println("error: --source file not found: " + source);
            return EXIT_FILE;
        }
        if (!Files.isRegularFile(target)) {
            err.println("error: --target file not found: " + target);
            return EXIT_FILE;
        }

        ComparisonReport report;
        try {
            report = new ComparisonEngine().compare(source, target);
        } catch (IOException e) {
            err.println("error: " + e.getMessage());
            return EXIT_FILE;
        }

        if (reportPath != null) {
            try {
                Files.writeString(reportPath, toJson(report));
                out.println(report.summary());
                out.println("report written: " + reportPath);
            } catch (IOException e) {
                err.println("error: could not write report: " + e.getMessage());
                return EXIT_FILE;
            }
        } else {
            out.println(report.summary());
        }
        return report.isEquivalent() ? EXIT_EQUIVALENT : EXIT_DIFFERS;
    }

    /** Serialise {@code report} to a deterministic JSON string suitable for audit deliverables. */
    static String toJson(ComparisonReport report) {
        ObjectMapper mapper = new ObjectMapper();
        mapper.enable(SerializationFeature.INDENT_OUTPUT);
        ObjectNode root = mapper.createObjectNode();
        root.put("result", report.result().name());
        root.put("source_event_count", report.sourceEventCount());
        root.put("target_event_count", report.targetEventCount());
        root.put("source_integrity_verified", report.sourceIntegrityVerified());
        root.put("target_integrity_verified", report.targetIntegrityVerified());
        root.put("report_timestamp", report.reportTimestamp());
        root.put("comparison_algorithm_version", report.comparisonAlgorithmVersion());

        ObjectNode partitions = root.putObject("per_partition_stats");
        for (Map.Entry<String, PartitionStats> entry : report.perPartitionStats().entrySet()) {
            PartitionStats s = entry.getValue();
            ObjectNode stats = partitions.putObject(entry.getKey());
            stats.put("source_count", s.sourceCount());
            stats.put("target_count", s.targetCount());
            stats.put("matching_count", s.matchingCount());
            stats.put("missing_count", s.missingCount());
            stats.put("differing_count", s.differingCount());
        }

        ArrayNode ordering = root.putArray("ordering_violations");
        report.orderingViolations()
                .forEach(
                        v -> {
                            ObjectNode o = ordering.addObject();
                            o.put("partition", v.partition());
                            o.put("expected_position", v.expectedPosition());
                            o.put("actual_position", v.actualPosition());
                        });

        ArrayNode missing = root.putArray("missing_from_target");
        report.missingFromTarget().forEach(h -> missing.add(h.toHex()));

        ArrayNode extraneous = root.putArray("extraneous_in_target");
        report.extraneousInTarget().forEach(h -> extraneous.add(h.toHex()));

        try {
            return mapper.writeValueAsString(root);
        } catch (Exception e) {
            return "{\"error\":\"json serialisation failed: " + e.getMessage() + "\"}";
        }
    }
}
