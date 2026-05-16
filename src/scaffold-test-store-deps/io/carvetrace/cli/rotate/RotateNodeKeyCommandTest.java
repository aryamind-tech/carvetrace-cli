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
package com.carvetrace.cli.rotate;

import static org.assertj.core.api.Assertions.assertThat;

import com.carvetrace.protocol.time.HybridLogicalClock;
import com.carvetrace.store.crypto.KeyManager;
import com.carvetrace.store.internal.crypto.NodeIdentity;
import com.carvetrace.store.internal.crypto.NodeTrustLog;
import com.carvetrace.store.internal.crypto.NodeTrustStore;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class RotateNodeKeyCommandTest {

    @Test
    void firstRotationBootstrapsTrustEntry(@TempDir Path tmp) throws Exception {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int exit =
                run(
                        out,
                        err,
                        "--data-dir",
                        tmp.toString(),
                        "--node-id",
                        "node-a",
                        "--cluster-id",
                        "cluster-east");
        assertThat(exit).isZero();
        assertThat(out.toString()).contains("rotated: new_cert_hash=");
        assertThat(out.toString()).contains("bootstrapped");

        // Files materialized.
        assertThat(Files.exists(tmp.resolve("keys/node.crt"))).isTrue();
        assertThat(Files.exists(tmp.resolve("keys/node.key"))).isTrue();

        // Trust log holds one entry.
        NodeIdentity identity = NodeIdentity.fromKeyPair(new KeyManager().generateKeyPair());
        try (NodeTrustLog log = NodeTrustLog.open(tmp, identity, new HybridLogicalClock())) {
            NodeTrustStore store = NodeTrustStore.build(log);
            assertThat(store.size()).isEqualTo(1);
            assertThat(store.listAll().get(0).nodeId()).isEqualTo("node-a");
        }
    }

    @Test
    void secondRotationWritesCertRotatedEvent(@TempDir Path tmp) throws Exception {
        // First rotation — bootstraps.
        StringWriter out1 = new StringWriter();
        StringWriter err1 = new StringWriter();
        int exit1 =
                run(
                        out1,
                        err1,
                        "--data-dir",
                        tmp.toString(),
                        "--node-id",
                        "n",
                        "--cluster-id",
                        "c");
        assertThat(exit1).isZero();

        byte[] oldCert = Files.readAllBytes(tmp.resolve("keys/node.crt"));

        // Second rotation — writes node.cert-rotated referencing old + new hashes.
        StringWriter out2 = new StringWriter();
        StringWriter err2 = new StringWriter();
        int exit2 =
                run(
                        out2,
                        err2,
                        "--data-dir",
                        tmp.toString(),
                        "--node-id",
                        "n",
                        "--cluster-id",
                        "c");
        assertThat(exit2).isZero();
        assertThat(out2.toString()).contains("retires in 7 days");

        byte[] newCert = Files.readAllBytes(tmp.resolve("keys/node.crt"));
        assertThat(newCert).isNotEqualTo(oldCert);

        NodeIdentity identity = NodeIdentity.fromKeyPair(new KeyManager().generateKeyPair());
        try (NodeTrustLog log = NodeTrustLog.open(tmp, identity, new HybridLogicalClock())) {
            // Two entries — old plus new (both ACTIVE; old retires explicitly).
            NodeTrustStore store = NodeTrustStore.build(log);
            assertThat(store.size()).isEqualTo(2);
        }
    }

    @Test
    void customRetireTtlReflectedInOutput(@TempDir Path tmp) throws Exception {
        // Bootstrap.
        StringWriter b = new StringWriter();
        run(
                b,
                new StringWriter(),
                "--data-dir",
                tmp.toString(),
                "--node-id",
                "n",
                "--cluster-id",
                "c");
        // Rotate with custom TTL.
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int exit =
                run(
                        out,
                        err,
                        "--data-dir",
                        tmp.toString(),
                        "--node-id",
                        "n",
                        "--cluster-id",
                        "c",
                        "--retire-ttl-days",
                        "30");
        assertThat(exit).isZero();
        assertThat(out.toString()).contains("retires in 30 days");
    }

    private static int run(StringWriter out, StringWriter err, String... args) {
        CommandLine cmd = new CommandLine(new RotateNodeKeyCommand());
        cmd.setOut(new PrintWriter(out));
        cmd.setErr(new PrintWriter(err));
        return cmd.execute(args);
    }
}
