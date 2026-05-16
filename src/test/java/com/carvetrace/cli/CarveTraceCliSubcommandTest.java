/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 * Proprietary commercial license.
 */
package com.carvetrace.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.PrintWriter;
import java.io.StringWriter;
import org.junit.jupiter.api.Test;
import picocli.CommandLine;

class CarveTraceCliSubcommandTest {

    @Test
    void retention_subcommand_registered_via_service_loader() {
        CommandLine cmd = CarveTraceCli.buildCommandLine();
        StringWriter out = new StringWriter();
        cmd.setOut(new PrintWriter(out));
        cmd.usage(cmd.getOut());
        String usage = out.toString();
        assertTrue(usage.contains("retention"), "retention subcommand should be listed");
    }

    @Test
    void version_flag_returns_zero() {
        StringWriter out = new StringWriter();
        CommandLine cmd = CarveTraceCli.buildCommandLine();
        cmd.setOut(new PrintWriter(out));
        int rc = cmd.execute("--version");
        assertEquals(0, rc);
        assertTrue(out.toString().contains("carvetrace"));
    }

    @Test
    void invalid_subcommand_returns_nonzero() {
        CommandLine cmd = CarveTraceCli.buildCommandLine();
        StringWriter err = new StringWriter();
        cmd.setErr(new PrintWriter(err));
        int rc = cmd.execute("nonexistent-subcommand");
        assertNotEquals(0, rc);
    }
}
