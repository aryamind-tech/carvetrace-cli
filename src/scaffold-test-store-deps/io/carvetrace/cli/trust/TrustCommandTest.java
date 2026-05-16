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
package com.carvetrace.cli.trust;

import static org.assertj.core.api.Assertions.assertThat;

import com.carvetrace.protocol.time.HybridLogicalClock;
import com.carvetrace.store.crypto.KeyManager;
import com.carvetrace.store.internal.crypto.NodeCertManager;
import com.carvetrace.store.internal.crypto.NodeIdentity;
import com.carvetrace.store.internal.crypto.NodeTrustLog;
import com.carvetrace.store.internal.crypto.NodeTrustStore;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class TrustCommandTest {

    @Test
    void listNodesEmptyOnFreshDataDir(@TempDir Path tmp) {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int exit = run(out, err, "list-nodes", "--data-dir", tmp.toString());
        assertThat(exit).isZero();
        assertThat(out.toString()).isEmpty();
    }

    @Test
    void listNodesShowsActiveAndRevoked(@TempDir Path tmp) throws Exception {
        // Seed the trust log with one active + one revoked entry.
        NodeIdentity identity = NodeIdentity.fromKeyPair(new KeyManager().generateKeyPair());
        try (NodeTrustLog log = NodeTrustLog.open(tmp, identity, new HybridLogicalClock())) {
            NodeTrustStore store = NodeTrustStore.build(log);
            X509Certificate certA =
                    NodeCertManager.loadOrCreate(tmp.resolve("a"), "node-a", "cluster-east")
                            .certificate();
            X509Certificate certB =
                    NodeCertManager.loadOrCreate(tmp.resolve("b"), "node-b", "cluster-east")
                            .certificate();
            store.recordEstablished("node-a", certA, "TrustOnFirstConnectPolicy");
            store.recordEstablished("node-b", certB, "TrustOnFirstConnectPolicy");
            store.recordRevoked(
                    "node-b",
                    NodeCertManager.computeCertHash(certB),
                    com.carvetrace.protocol.lifecycle.NodeTrustCodec.REASON_COMPROMISE);
        }

        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int exit = run(out, err, "list-nodes", "--data-dir", tmp.toString());
        assertThat(exit).isZero();
        String text = out.toString();
        assertThat(text).contains("ACTIVE\tnode-a");
        assertThat(text).contains("REVOKED\tnode-b");
        assertThat(text).contains("revoke_reason=compromise");
    }

    @Test
    void listNodesJsonFormat(@TempDir Path tmp) throws Exception {
        NodeIdentity identity = NodeIdentity.fromKeyPair(new KeyManager().generateKeyPair());
        try (NodeTrustLog log = NodeTrustLog.open(tmp, identity, new HybridLogicalClock())) {
            NodeTrustStore store = NodeTrustStore.build(log);
            X509Certificate cert =
                    NodeCertManager.loadOrCreate(tmp.resolve("a"), "node-a", "c").certificate();
            store.recordEstablished("node-a", cert, "policy-x");
        }

        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int exit = run(out, err, "list-nodes", "--data-dir", tmp.toString(), "--json");
        assertThat(exit).isZero();
        String json = out.toString();
        assertThat(json).contains("\"count\":1");
        assertThat(json).contains("\"node_id\":\"node-a\"");
        assertThat(json).contains("\"established_via\":\"policy-x\"");
    }

    @Test
    void revokeNodeRequiresConfirmFlag(@TempDir Path tmp) throws Exception {
        seedActive(tmp, "node-a");
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        // No --confirm — picocli reports "missing required option".
        int exit = run(out, err, "revoke-node", "--data-dir", tmp.toString(), "node-a");
        assertThat(exit).isEqualTo(CommandLine.ExitCode.USAGE);
        assertThat(err.toString()).containsIgnoringCase("--confirm");
    }

    @Test
    void revokeNodeWritesTrustRevokedEvent(@TempDir Path tmp) throws Exception {
        seedActive(tmp, "node-a");

        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int exit =
                run(out, err, "revoke-node", "--data-dir", tmp.toString(), "node-a", "--confirm");
        assertThat(exit).isZero();
        assertThat(out.toString()).contains("revoked 1 trust entrie(s) for node 'node-a'");

        // Verify chain entry landed.
        NodeIdentity identity = NodeIdentity.fromKeyPair(new KeyManager().generateKeyPair());
        try (NodeTrustLog log = NodeTrustLog.open(tmp, identity, new HybridLogicalClock())) {
            NodeTrustStore store = NodeTrustStore.build(log);
            assertThat(store.listActive()).isEmpty();
            assertThat(store.listAll()).hasSize(1);
            assertThat(store.listAll().get(0).status()).isEqualTo(NodeTrustStore.Status.REVOKED);
            assertThat(store.listAll().get(0).revokeReason()).isEqualTo("compromise");
        }
    }

    @Test
    void revokeUnknownNodeFails(@TempDir Path tmp) throws Exception {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int exit =
                run(
                        out,
                        err,
                        "revoke-node",
                        "--data-dir",
                        tmp.toString(),
                        "nonexistent",
                        "--confirm");
        assertThat(exit).isEqualTo(CommandLine.ExitCode.USAGE);
        assertThat(err.toString()).contains("nonexistent");
    }

    private static void seedActive(Path dataDir, String nodeId) throws Exception {
        NodeIdentity identity = NodeIdentity.fromKeyPair(new KeyManager().generateKeyPair());
        try (NodeTrustLog log = NodeTrustLog.open(dataDir, identity, new HybridLogicalClock())) {
            NodeTrustStore store = NodeTrustStore.build(log);
            X509Certificate cert =
                    NodeCertManager.loadOrCreate(dataDir.resolve("p-" + nodeId), nodeId, "c")
                            .certificate();
            store.recordEstablished(nodeId, cert, "p");
        }
    }

    private static int run(StringWriter out, StringWriter err, String... args) {
        CommandLine cmd = new CommandLine(new TrustCommand());
        cmd.setOut(new PrintWriter(out));
        cmd.setErr(new PrintWriter(err));
        return cmd.execute(args);
    }
}
