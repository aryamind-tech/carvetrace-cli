/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 *
 * This file is part of Carvetrace commercial software.
 * Use is governed by the proprietary license at the repository root
 * (see LICENSE file). Commercial license terms apply.
 */
package com.carvetrace.cli.tsa;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/**
 * Smoke tests for the {@code carvetrace tsa-upgrade-ots} subcommand. We exercise the picocli
 * wiring + every fail-fast path (missing file, --write without --signing-key, missing key
 * file, --signing-key without --write). The happy-path Bitcoin upgrade + re-sign + verify
 * roundtrip is exercised in Phase 5 manual E2E against a real CanonicalReport with a real
 * partial proof ; that flow requires real Bitcoin confirmation and lives outside the unit-test
 * suite (see {@code docs/ots-e2e-test.md}).
 */
class TsaUpgradeOtsCommandTest {

    @Test
    void exits_3_when_report_does_not_exist(@TempDir Path tmp) {
        Path missing = tmp.resolve("nope.bin");
        int rc = new CommandLine(new TsaUpgradeOtsCommand()).execute(missing.toString());
        assertEquals(3, rc);
    }

    @Test
    void exits_3_when_file_is_not_a_canonical_report(@TempDir Path tmp) throws Exception {
        Path f = tmp.resolve("junk.bin");
        Files.write(f, new byte[] {0x01, 0x02, 0x03, 0x04, 0x05});
        int rc = new CommandLine(new TsaUpgradeOtsCommand()).execute(f.toString());
        assertEquals(3, rc);
    }

    @Test
    void write_without_signing_key_fails_fast_before_network(@TempDir Path tmp) throws Exception {
        // Any file ; we expect the validation to refuse before parsing or network.
        Path f = tmp.resolve("any.bin");
        Files.write(f, new byte[] {0x01});
        StringWriter err = new StringWriter();
        CommandLine cmd = new CommandLine(new TsaUpgradeOtsCommand());
        cmd.setErr(new PrintWriter(err));
        int rc = cmd.execute(f.toString(), "--write");
        assertEquals(3, rc);
        String errOut = err.toString();
        assertTrue(
                errOut.contains("--write requires --signing-key"),
                "expected fail-fast message, got: " + errOut);
        // Critical : did NOT mention parse / network errors — fail-fast happened first.
        assertTrue(!errOut.contains("could not parse"), "should fail before parse");
    }

    @Test
    void write_with_nonexistent_signing_key_fails_with_clear_message(@TempDir Path tmp)
            throws Exception {
        Path f = tmp.resolve("any.bin");
        Files.write(f, new byte[] {0x01});
        StringWriter err = new StringWriter();
        CommandLine cmd = new CommandLine(new TsaUpgradeOtsCommand());
        cmd.setErr(new PrintWriter(err));
        int rc =
                cmd.execute(
                        f.toString(),
                        "--write",
                        "--signing-key",
                        tmp.resolve("does-not-exist.pem").toString());
        assertEquals(3, rc);
        assertTrue(err.toString().contains("signing key not found"));
    }

    @Test
    void signing_key_without_write_prints_warning_but_runs(@TempDir Path tmp) throws Exception {
        // Empty / junk file ; the warning should print to stdout, and we still expect rc=3
        // because the file isn't a valid report. We only care that we got past the warning
        // branch and reached the parse step.
        Path f = tmp.resolve("junk.bin");
        Files.write(f, new byte[] {0x01, 0x02});
        Path keyStub = tmp.resolve("key.pem");
        Files.write(keyStub, new byte[] {0});
        StringWriter out = new StringWriter();
        CommandLine cmd = new CommandLine(new TsaUpgradeOtsCommand());
        cmd.setOut(new PrintWriter(out));
        int rc = cmd.execute(f.toString(), "--signing-key", keyStub.toString());
        // rc=3 because the file isn't a parseable report ; the warning print fired first.
        assertEquals(3, rc);
        assertTrue(
                out.toString().contains("--signing-key is set but --write is not"),
                "expected unused-key warning, got: " + out);
    }

    @Test
    void help_string_documents_the_new_flags() {
        CommandLine cmd = new CommandLine(new TsaUpgradeOtsCommand());
        String help = cmd.getUsageMessage();
        assertTrue(help.contains("--write"), help);
        assertTrue(help.contains("--signing-key"), help);
        assertTrue(help.contains("--output"), help);
        assertNotEquals(0, help.length());
    }
}
