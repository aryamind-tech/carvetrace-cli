/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.verify;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/**
 * USER.REPORT.UPGRADE.V2 Phase 5 — coverage for the .ctp dispatch branch added to {@link
 * VerifyCommand}.
 *
 * <p>Uses the cross-impl conformance fixtures shipped in {@code carvetrace-verify-wasm} so we
 * exercise byte-identical wire artefacts without re-deriving them at test time. If the sibling repo
 * is not present (e.g. external CI without the full workspace), the fixture-dependent tests resolve
 * to a no-op via {@code assumeTrue}.
 */
class VerifyCommandCtpDispatchTest {

    private static final Path WASM_FIXTURE_DIR =
            Paths.get("/home/othman/projects/carvetrace-verify-wasm/tests/fixtures");

    private static int run(StringWriter out, StringWriter err, String... args) {
        CommandLine c = new CommandLine(new VerifyCommand());
        c.setOut(new PrintWriter(out));
        c.setErr(new PrintWriter(err));
        return c.execute(args);
    }

    @Test
    void random_bytes_fail_all_three_parsers_and_exit_3(@TempDir Path tmp) throws Exception {
        // The 3rd try-branch (.ctp) must not swallow a parse failure — it must surface the
        // multi-parser error chain as exit 3.
        Path garbage = tmp.resolve("not-a-real-artifact.bin");
        Files.write(garbage, "this is not a CarveTrace artefact".getBytes());
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc = run(out, err, garbage.toString());
        assertEquals(3, rc, "non-artefact bytes must exit 3, not 2 (FAILED)");
        String allErr = err.toString();
        assertTrue(
                allErr.contains("report parse error")
                        && allErr.contains("spotlight parse error")
                        && allErr.contains(".ctp parse error"),
                "stderr must enumerate all 3 parser errors — got:\n" + allErr);
    }

    @Test
    void valid_ctp_fixture_dispatches_to_ctp_branch_and_exits_0() throws Exception {
        Path fixture = WASM_FIXTURE_DIR.resolve("vector_a.ctp");
        org.junit.jupiter.api.Assumptions.assumeTrue(
                Files.isRegularFile(fixture),
                "WASM fixture missing — skip (sibling repo not present)");
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc = run(out, err, fixture.toString());
        assertEquals(
                0,
                rc,
                () -> "valid .ctp fixture must verify ; stdout:\n" + out + "\nstderr:\n" + err);
        assertTrue(
                out.toString().contains("File type           : CTP"),
                "stdout must announce CTP dispatch — got:\n" + out);
    }

    @Test
    void payload_tampered_ctp_fixture_is_rejected() throws Exception {
        // The wire format includes a SHA-256 over payload bytes in the header, so a
        // payload-only tamper trips the parser before verification gets a chance to run. That
        // surfaces as exit 3 (parse failure) rather than exit 2 (verification failure). Both
        // are detection ; we honestly document the layer rather than collapsing them.
        Path fixture = WASM_FIXTURE_DIR.resolve("vector_b_payload_tampered.ctp");
        org.junit.jupiter.api.Assumptions.assumeTrue(
                Files.isRegularFile(fixture),
                "WASM fixture missing — skip (sibling repo not present)");
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc = run(out, err, fixture.toString());
        assertTrue(
                rc == 2 || rc == 3,
                () ->
                        "payload-tampered .ctp must NOT verify (exit 2 or 3) ; got exit "
                                + rc
                                + " stdout:\n"
                                + out
                                + "\nstderr:\n"
                                + err);
        assertTrue(
                err.toString().contains("SHA-256") || out.toString().contains("FAILED"),
                "either the parse error or the verifier output must surface the tamper");
    }

    @Test
    void signature_tampered_ctp_fixture_is_rejected() throws Exception {
        // Signature tampering passes the wire-format integrity checks (the payload bytes are
        // intact) and fails at the ECDSA verification step → exit 2.
        Path fixture = WASM_FIXTURE_DIR.resolve("vector_b_signature_tampered.ctp");
        org.junit.jupiter.api.Assumptions.assumeTrue(
                Files.isRegularFile(fixture),
                "WASM fixture missing — skip (sibling repo not present)");
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc = run(out, err, fixture.toString());
        assertTrue(
                rc == 2 || rc == 3,
                () ->
                        "signature-tampered .ctp must NOT verify (exit 2 or 3) ; got exit "
                                + rc
                                + " stdout:\n"
                                + out
                                + "\nstderr:\n"
                                + err);
    }
}
