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
package com.carvetrace.cli.cluster;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.PrintWriter;
import java.io.StringWriter;
import org.junit.jupiter.api.Test;
import picocli.CommandLine;

class ClusterCommandTest {

    @Test
    void joinPrintsRunbook() {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        CommandLine cmd = new CommandLine(new ClusterCommand());
        cmd.setOut(new PrintWriter(out));
        cmd.setErr(new PrintWriter(err));
        int exit = cmd.execute("join", "--bootstrap", "node-a:7000");
        assertThat(exit).isZero();
        String runbook = out.toString();
        assertThat(runbook).contains("Cluster join runbook (D46.4)");
        assertThat(runbook).contains("node-a:7000");
        assertThat(runbook).contains("clusterJoinAllowed=true");
        assertThat(runbook).contains("clusterJoinAllowed=false");
        assertThat(runbook).contains("carvetrace trust list-nodes");
    }

    @Test
    void joinRequiresBootstrap() {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        CommandLine cmd = new CommandLine(new ClusterCommand());
        cmd.setOut(new PrintWriter(out));
        cmd.setErr(new PrintWriter(err));
        int exit = cmd.execute("join");
        assertThat(exit).isEqualTo(CommandLine.ExitCode.USAGE);
    }
}
