/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 * Proprietary commercial license.
 */
package com.carvetrace.cli.retention;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.PrintWriter;
import java.io.StringWriter;
import org.junit.jupiter.api.Test;
import picocli.CommandLine;

class RetentionCommandValidationTest {

    @Test
    void missing_policy_arg_reports_usage_error() {
        StringWriter err = new StringWriter();
        CommandLine cmd = new CommandLine(new RetentionCommand());
        cmd.setErr(new PrintWriter(err));
        int rc = cmd.execute("apply", "--source", "/x", "--archive", "s3://b/");
        assertNotEquals(0, rc); // picocli reports missing required option
    }

    @Test
    void missing_source_arg_reports_usage_error() {
        StringWriter err = new StringWriter();
        CommandLine cmd = new CommandLine(new RetentionCommand());
        cmd.setErr(new PrintWriter(err));
        int rc = cmd.execute("apply", "--policy", "/p.yaml", "--archive", "s3://b/");
        assertNotEquals(0, rc);
    }

    @Test
    void help_flag_prints_usage_and_exits_zero() {
        StringWriter out = new StringWriter();
        CommandLine cmd = new CommandLine(new RetentionCommand());
        cmd.setOut(new PrintWriter(out));
        int rc = cmd.execute("apply", "--help");
        assertEquals(0, rc);
        assertTrue(out.toString().contains("--policy"));
        assertTrue(out.toString().contains("--source"));
        assertTrue(out.toString().contains("--archive"));
    }
}
