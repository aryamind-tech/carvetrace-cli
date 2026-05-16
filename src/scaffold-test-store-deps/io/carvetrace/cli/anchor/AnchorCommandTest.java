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
package com.carvetrace.cli.anchor;

import static org.assertj.core.api.Assertions.assertThat;

import com.carvetrace.cli.CarvetraceCli;
import com.carvetrace.protocol.lifecycle.ExternalTimeAnchorCodec;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/**
 * Smoke tests for {@code carvetrace anchor}. The {@code verify} subcommand exercises the same
 * Rfc3161AnchorVerifier code path that the live verifier uses; the {@code trigger} and {@code
 * status} subcommands are tested for surface-area smoke (help screens, argument parsing, sane error
 * messages on bad inputs) per the prompt 09.14 pragmatic guidance ("smoke-test via direct main(...)
 * invocation if possible. Don't build a full integration harness").
 *
 * <p>Producing a real RFC 3161 token in a CLI test would require either dragging in Bouncy Castle's
 * TSP API at the CLI test scope (heavyweight) or mocking out a TSA at the verifier seam (would
 * prove little beyond what {@code carvetrace-verify}'s own tests already prove). Instead the {@code
 * verify} test feeds a malformed token and asserts the FAIL exit code and attribution code surface
 * — covering the parse error path end-to-end through picocli, the codec, and the verifier.
 */
class AnchorCommandTest {

    @TempDir Path tmp;

    @Test
    @DisplayName("anchor --help prints usage covering all three subcommands")
    void helpListsSubcommands() {
        ExecResult r = runCli("anchor", "--help");
        assertThat(r.exitCode).isZero();
        assertThat(r.out).contains("trigger", "status", "verify");
    }

    @Test
    @DisplayName("anchor (no args) prints usage with exit 0")
    void noArgsPrintsUsage() {
        ExecResult r = runCli("anchor");
        assertThat(r.exitCode).isZero();
        assertThat(r.out).containsAnyOf("Usage", "trigger", "verify");
    }

    @Test
    @DisplayName("anchor trigger --producer=... runs without error in v0.1.0 stub mode")
    void triggerStubReturnsZero() {
        ExecResult r = runCli("anchor", "trigger", "--producer=payments");
        assertThat(r.exitCode).isZero();
        assertThat(r.out).contains("payments");
    }

    @Test
    @DisplayName("anchor verify on a malformed payload exits 1 with a FAIL line")
    void verifyMalformedPayloadFailsCleanly() throws Exception {
        // Build an ExternalTimeAnchor payload with bogus token bytes — the codec parses, the
        // verifier fails with EXTERNAL_TIME_ANCHOR_MALFORMED.
        byte[] chainHash = repeated((byte) 0x77);
        byte[] junkToken = new byte[] {0x30, 0x05, 0x00, 0x01, 0x02, 0x03}; // not valid CMS
        byte[] payload = ExternalTimeAnchorCodec.encode(chainHash, junkToken, "FreeTSA", 1L);
        Path payloadFile = tmp.resolve("anchor.bin");
        Files.write(payloadFile, payload);

        ExecResult r = runCli("anchor", "verify", payloadFile.toString());
        assertThat(r.exitCode).isEqualTo(1);
        assertThat(r.out).contains("FAIL", "EXTERNAL_TIME_ANCHOR_MALFORMED");
    }

    @Test
    @DisplayName("anchor verify on a non-existent file exits 2")
    void verifyMissingFileExitsTwo() {
        ExecResult r = runCli("anchor", "verify", tmp.resolve("does-not-exist.bin").toString());
        assertThat(r.exitCode).isEqualTo(2);
        assertThat(r.err).contains("not found");
    }

    @Test
    @DisplayName("anchor status without --anchor-dir exits with picocli usage error")
    void statusRequiresAnchorDir() {
        ExecResult r = runCli("anchor", "status", "--producer=payments");
        assertThat(r.exitCode).isNotZero();
    }

    @Test
    @DisplayName("anchor status against an empty dir prints zero PASS / zero FAIL")
    void statusEmptyDirIsZeroFail() throws Exception {
        Path emptyDir = tmp.resolve("anchors-empty");
        Files.createDirectories(emptyDir);
        ExecResult r =
                runCli("anchor", "status", "--producer=payments", "--anchor-dir=" + emptyDir);
        assertThat(r.exitCode).isZero();
        assertThat(r.out).contains("0 PASS", "0 FAIL");
    }

    @Test
    @DisplayName("anchor status against a dir with a malformed payload exits 1")
    void statusFlagsMalformedPayload() throws Exception {
        Path anchorDir = tmp.resolve("anchors-bad");
        Files.createDirectories(anchorDir);
        byte[] payload =
                ExternalTimeAnchorCodec.encode(
                        repeated((byte) 0x44),
                        new byte[] {0x30, 0x05, 0x00, 0x01, 0x02, 0x03},
                        "Test",
                        1L);
        Files.write(anchorDir.resolve("a.bin"), payload);
        ExecResult r =
                runCli("anchor", "status", "--producer=payments", "--anchor-dir=" + anchorDir);
        assertThat(r.exitCode).isEqualTo(1);
        assertThat(r.out).contains("FAIL", "1 FAIL");
    }

    private static byte[] repeated(byte b) {
        byte[] out = new byte[32];
        java.util.Arrays.fill(out, b);
        return out;
    }

    private record ExecResult(int exitCode, String out, String err) {}

    private static ExecResult runCli(String... args) {
        StringWriter outBuf = new StringWriter();
        StringWriter errBuf = new StringWriter();
        CommandLine cmd = CarvetraceCli.buildCommandLine();
        cmd.setOut(new PrintWriter(outBuf));
        cmd.setErr(new PrintWriter(errBuf));
        int code = cmd.execute(args);
        return new ExecResult(code, outBuf.toString(), errBuf.toString());
    }
}
