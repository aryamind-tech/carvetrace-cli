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
package com.carvetrace.cli.key;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.PrintWriter;
import java.io.StringWriter;
import org.junit.jupiter.api.Test;
import picocli.CommandLine;

/**
 * Wiring + error-path tests for {@code carvetrace key} (D52, prompt 09.16). These tests run
 * unconditionally — they exercise picocli wiring, env-var validation, and missing-library error
 * surfacing without instantiating a real PKCS#11 provider. SoftHSM2-backed end-to-end coverage
 * lives in {@code KeyCommandSoftHsmTest} and is gated on SoftHSM2 availability.
 */
class KeyCommandTest {

    @Test
    void genReportsMissingPinEnv() {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        // Use an env var name that is guaranteed not to be set on the test host.
        String unsetEnv = "CARVETRACE_TEST_DEFINITELY_UNSET_PIN_" + System.nanoTime();

        int exit =
                run(
                        out,
                        err,
                        "gen",
                        "--library=/this/path/should/not/exist/libpkcs11.so",
                        "--alias=test-alias",
                        "--pin-env=" + unsetEnv);

        assertThat(exit).as("missing-PIN-env exit code").isEqualTo(2);
        assertThat(err.toString()).contains(unsetEnv);
        assertThat(err.toString()).contains("unset");
    }

    @Test
    void infoReportsMissingPinEnv() {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        String unsetEnv = "CARVETRACE_TEST_DEFINITELY_UNSET_PIN_" + System.nanoTime();

        int exit =
                run(
                        out,
                        err,
                        "info",
                        "--library=/this/path/should/not/exist/libpkcs11.so",
                        "--alias=test-alias",
                        "--pin-env=" + unsetEnv);

        assertThat(exit).isEqualTo(2);
        assertThat(err.toString()).contains(unsetEnv);
    }

    @Test
    void genRequiresLibraryAndAlias() {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int exit = run(out, err, "gen");
        // picocli reports 2 for missing required parameters.
        assertThat(exit).isEqualTo(2);
        assertThat(err.toString()).contains("--library");
    }

    @Test
    void infoRequiresLibraryAndAlias() {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int exit = run(out, err, "info");
        assertThat(exit).isEqualTo(2);
        assertThat(err.toString()).contains("--library");
    }

    @Test
    void helpListsBothSubcommands() {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int exit = run(out, err, "--help");
        assertThat(exit).isZero();
        String text = out.toString();
        assertThat(text).contains("gen");
        assertThat(text).contains("info");
    }

    /**
     * If an env var named {@code CARVETRACE_TEST_PKCS11_PIN_PRESENT} happens to be set in the host
     * environment, {@code key gen} reaches the SDK layer and surfaces the missing-library error
     * (because we point at a fake path). Asserts the error chain ends in the SDK's clear "library
     * not found" message rather than NPE / class-cast / etc.
     */
    @Test
    void genWithPinEnvSetSurfacesSdkError() {
        String envName = "CARVETRACE_TEST_PKCS11_PIN_PRESENT";
        String pinPresent = System.getenv(envName);
        if (pinPresent == null || pinPresent.isEmpty()) {
            // We can't setenv from Java; just assert the missing-PIN branch above already covers
            // the no-env case. This single test is conditional on the operator pre-setting the
            // env var before running the suite. When unset, the branch is documented above.
            return;
        }
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int exit =
                run(
                        out,
                        err,
                        "gen",
                        "--library=/this/path/should/not/exist/libpkcs11.so",
                        "--alias=test-alias",
                        "--pin-env=" + envName);
        assertThat(exit).isEqualTo(1);
        assertThat(err.toString()).contains("PKCS#11 library not found");
    }

    private static int run(StringWriter out, StringWriter err, String... args) {
        CommandLine cmd = new CommandLine(new KeyCommand());
        cmd.setOut(new PrintWriter(out));
        cmd.setErr(new PrintWriter(err));
        return cmd.execute(args);
    }
}
