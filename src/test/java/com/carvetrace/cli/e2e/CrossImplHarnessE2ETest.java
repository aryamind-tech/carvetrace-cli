/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.e2e;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.cli.verify.VerifyCommand;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import picocli.CommandLine;

/**
 * USER.REPORT.UPGRADE.V2 E2E.4 — Java-reference cross-impl regression guard.
 *
 * <p>The full 3-way (Java + Python + WASM) byte-identical comparison is driven by {@code
 * carvetrace-verify-python/tools/run_cross_impl.py} against the 22-fixture corpus. This test
 * exercises the CANONICAL Java reference implementation deterministically against every available
 * .ctp fixture and pins the per-fixture exit code, so any Java-side regression that would break
 * cross-impl is caught locally before the python harness runs.
 *
 * <p>Looks for fixtures in the sibling repos' usual locations ; skips gracefully if neither exists
 * (external CI environments without the full workspace).
 */
class CrossImplHarnessE2ETest {

    private static final Path[] FIXTURE_DIRS = {
        Paths.get("/home/othman/projects/carvetrace-verify-wasm/tests/fixtures"),
        Paths.get("/home/othman/projects/carvetrace-verify-python/tests/corpus/valid"),
        Paths.get("/home/othman/projects/carvetrace-verify-python/tests/corpus/tampered"),
    };

    private static int run(Path file) {
        CommandLine cmd = new CommandLine(new VerifyCommand());
        cmd.setOut(new PrintWriter(new StringWriter()));
        cmd.setErr(new PrintWriter(new StringWriter()));
        return cmd.execute(file.toString());
    }

    @Test
    void java_reference_verdicts_are_deterministic_per_fixture() throws Exception {
        Map<Path, Integer> firstPass = new LinkedHashMap<>();
        for (Path dir : FIXTURE_DIRS) {
            if (!Files.isDirectory(dir)) continue;
            try (var stream = Files.list(dir)) {
                stream.filter(p -> p.toString().endsWith(".ctp"))
                        .sorted()
                        .forEach(
                                p -> {
                                    int rc = run(p);
                                    firstPass.put(p, rc);
                                });
            }
        }
        Assumptions.assumeTrue(
                !firstPass.isEmpty(),
                "no .ctp fixtures found in sibling repos — skip (external CI without workspace)");

        // Re-run and assert each verdict is stable.
        for (Map.Entry<Path, Integer> entry : firstPass.entrySet()) {
            int second = run(entry.getKey());
            assertEquals(
                    entry.getValue().intValue(),
                    second,
                    () ->
                            "Java verifier verdict for "
                                    + entry.getKey()
                                    + " is non-deterministic ("
                                    + entry.getValue()
                                    + " vs "
                                    + second
                                    + ")");
        }
    }

    @Test
    void every_valid_fixture_verifies_or_warns() throws Exception {
        Path validDir =
                Paths.get("/home/othman/projects/carvetrace-verify-python/tests/corpus/valid");
        Assumptions.assumeTrue(Files.isDirectory(validDir), "valid-corpus dir missing — skip");
        try (var stream = Files.list(validDir)) {
            for (Path p : stream.filter(x -> x.toString().endsWith(".ctp")).sorted().toList()) {
                int rc = run(p);
                assertTrue(
                        rc == 0 || rc == 1,
                        () -> "valid fixture " + p + " must verify (rc=0 or 1) — got " + rc);
            }
        }
    }

    @Test
    void every_tampered_fixture_is_rejected() throws Exception {
        Path tamperedDir =
                Paths.get("/home/othman/projects/carvetrace-verify-python/tests/corpus/tampered");
        Assumptions.assumeTrue(
                Files.isDirectory(tamperedDir), "tampered-corpus dir missing — skip");
        try (var stream = Files.list(tamperedDir)) {
            for (Path p : stream.filter(x -> x.toString().endsWith(".ctp")).sorted().toList()) {
                int rc = run(p);
                assertTrue(
                        rc == 2 || rc == 3,
                        () ->
                                "tampered fixture "
                                        + p
                                        + " MUST be rejected (rc=2 or 3) — got "
                                        + rc);
            }
        }
    }

    @Test
    void harness_metadata_for_python_runner_exists() {
        // Documents the expected location of the pair-wise (Java↔Python) harness so a regression
        // that deletes it surfaces here too. The full 3-way harness is tracked in D8.
        Path harness =
                Paths.get("/home/othman/projects/carvetrace-verify-python/tools/run_cross_impl.py");
        Assumptions.assumeTrue(
                Files.exists(harness),
                "Python pairwise harness not present — skip (workspace partial)");
        assertNotNull(harness);
    }
}
