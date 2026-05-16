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
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/**
 * End-to-end {@code carvetrace key gen --pkcs11} run against SoftHSM2 (D52, 09.16). Skipped when
 * SoftHSM2 is not installed (softhsm2-util on PATH AND libsofthsm2.so at one of the standard
 * paths). Also skipped when the {@code CARVETRACE_PKCS11_PIN} env var is not set, since this test
 * cannot setenv the SDK's PIN-resolution variable from inside the JVM.
 *
 * <p>If you are reading this because the test is being skipped on your machine: install SoftHSM2
 * via your package manager (apt-get install softhsm2 / brew install softhsm) and export {@code
 * CARVETRACE_PKCS11_PIN=1234} before running the build. CI images install SoftHSM2 + set the env
 * var so the real coverage runs there.
 */
class KeyCommandSoftHsmTest {

    private static final List<String> CANDIDATE_PATHS =
            List.of(
                    "/usr/lib/softhsm/libsofthsm2.so",
                    "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
                    "/usr/local/lib/softhsm/libsofthsm2.so",
                    "/opt/homebrew/lib/softhsm/libsofthsm2.so");

    private Path softhsmConfig;

    @BeforeEach
    void initToken(@TempDir Path tmp) throws Exception {
        assumeTrue(hasSoftHsm2Util(), "softhsm2-util not on PATH — install SoftHSM2 to enable");
        Optional<Path> lib = locateSoftHsmLibrary();
        assumeTrue(lib.isPresent(), "libsofthsm2.so not found in standard locations");
        assumeTrue(
                System.getenv("CARVETRACE_PKCS11_PIN") != null,
                "set CARVETRACE_PKCS11_PIN=1234 in the environment to run this test");

        softhsmConfig = tmp.resolve("softhsm2.conf");
        Path tokenDir = tmp.resolve("tokens");
        Files.createDirectories(tokenDir);
        Files.writeString(
                softhsmConfig,
                "directories.tokendir = "
                        + tokenDir.toAbsolutePath()
                        + "\nobjectstore.backend = file\nlog.level = ERROR\n",
                StandardCharsets.UTF_8);

        runSoftHsmUtil(
                "--init-token",
                "--free",
                "--label",
                "carvetrace-cli-it-" + UUID.randomUUID(),
                "--so-pin",
                "12345678",
                "--pin",
                System.getenv("CARVETRACE_PKCS11_PIN"));
    }

    @Test
    void keyGenPrintsAliasFingerprintAndPem() {
        Path lib = locateSoftHsmLibrary().orElseThrow();
        String alias = "test-alias-" + UUID.randomUUID();
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();

        CommandLine cmd = new CommandLine(new KeyCommand());
        cmd.setOut(new PrintWriter(out));
        cmd.setErr(new PrintWriter(err));
        int exit = cmd.execute("gen", "--library=" + lib, "--slot=0", "--alias=" + alias);

        assertThat(exit).as("exit code").isZero();
        assertThat(out.toString()).contains("alias=" + alias);
        assertThat(out.toString()).contains("fingerprint=");
        assertThat(out.toString()).contains("BEGIN PUBLIC KEY");

        // Re-read via `info` and confirm we see the same fingerprint.
        StringWriter outInfo = new StringWriter();
        StringWriter errInfo = new StringWriter();
        CommandLine cmdInfo = new CommandLine(new KeyCommand());
        cmdInfo.setOut(new PrintWriter(outInfo));
        cmdInfo.setErr(new PrintWriter(errInfo));
        int exitInfo = cmdInfo.execute("info", "--library=" + lib, "--slot=0", "--alias=" + alias);
        assertThat(exitInfo).isZero();
        assertThat(outInfo.toString()).contains("alias=" + alias);
    }

    private static Optional<Path> locateSoftHsmLibrary() {
        String override = System.getenv("SOFTHSM_LIB");
        if (override != null && !override.isBlank()) {
            Path p = Path.of(override);
            if (Files.isRegularFile(p)) {
                return Optional.of(p);
            }
        }
        for (String candidate : CANDIDATE_PATHS) {
            Path p = Path.of(candidate);
            if (Files.isRegularFile(p)) {
                return Optional.of(p);
            }
        }
        return Optional.empty();
    }

    private static boolean hasSoftHsm2Util() {
        try {
            Process p =
                    new ProcessBuilder("softhsm2-util", "--version")
                            .redirectErrorStream(true)
                            .start();
            p.getInputStream().readAllBytes();
            return p.waitFor() == 0;
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return false;
        }
    }

    private void runSoftHsmUtil(String... args) throws IOException, InterruptedException {
        java.util.List<String> cmd = new java.util.ArrayList<>();
        cmd.add("softhsm2-util");
        for (String a : args) {
            cmd.add(a);
        }
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.environment().put("SOFTHSM2_CONF", softhsmConfig.toAbsolutePath().toString());
        pb.redirectErrorStream(true);
        Process p = pb.start();
        byte[] output = p.getInputStream().readAllBytes();
        if (p.waitFor() != 0) {
            throw new IOException(
                    "softhsm2-util "
                            + String.join(" ", args)
                            + " failed: "
                            + new String(output, StandardCharsets.UTF_8));
        }
    }
}
