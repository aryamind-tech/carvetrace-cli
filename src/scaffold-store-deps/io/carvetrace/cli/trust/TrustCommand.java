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

import com.carvetrace.protocol.lifecycle.NodeTrustCodec;
import com.carvetrace.protocol.time.HybridLogicalClock;
import com.carvetrace.store.crypto.KeyManager;
import com.carvetrace.store.internal.crypto.NodeIdentity;
import com.carvetrace.store.internal.crypto.NodeTrustLog;
import com.carvetrace.store.internal.crypto.NodeTrustStore;
import java.io.PrintWriter;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace trust} — inspect and manage the node-trust log (D46.7, prompt 09.10). Direct on-disk
 * access to a node's trust log + RocksDB sidecar; same offline pattern as {@code carvetrace tag} and
 * {@code carvetrace query}: the CLI assumes the node is offline (single-process invariant on the trust
 * log file).
 *
 * <h2>Subcommands</h2>
 *
 * <ul>
 *   <li>{@code carvetrace trust list-nodes} — print every entry currently in the trust store.
 *   <li>{@code carvetrace trust revoke-node <node_id> --confirm} — operator-initiated revocation per
 *       D46.7. Writes a {@code node.trust-revoked(reason="compromise")} event to the local
 *       node-trust chain.
 * </ul>
 */
@Command(
        name = "trust",
        description = "Inspect and manage the node-trust store.",
        mixinStandardHelpOptions = true,
        subcommands = {TrustCommand.ListNodes.class, TrustCommand.RevokeNode.class})
public final class TrustCommand {

    @Command(
            name = "list-nodes",
            description = "List every entry in the local node-trust store (active + revoked).",
            mixinStandardHelpOptions = true)
    public static final class ListNodes implements Callable<Integer> {

        @Spec CommandLine.Model.CommandSpec spec;

        @Option(
                names = "--data-dir",
                required = true,
                description = "Node data directory (containing node-trust/log.dat).")
        Path dataDir;

        @Option(
                names = "--json",
                description = "Emit JSON envelope instead of human-readable lines.")
        boolean json;

        @Override
        public Integer call() throws Exception {
            NodeIdentity identity = ephemeralIdentity();
            try (NodeTrustLog log =
                    NodeTrustLog.open(dataDir, identity, new HybridLogicalClock())) {
                NodeTrustStore store = NodeTrustStore.build(log);
                List<NodeTrustStore.TrustEntry> entries = store.listAll();
                PrintWriter out = spec.commandLine().getOut();
                if (json) {
                    emitJson(out, entries);
                } else {
                    emitPlain(out, entries);
                }
                out.flush();
            }
            return 0;
        }

        private static void emitPlain(PrintWriter out, List<NodeTrustStore.TrustEntry> entries) {
            HexFormat hex = HexFormat.of();
            for (NodeTrustStore.TrustEntry entry : entries) {
                out.printf(
                        "%s\t%s\thash=%s\testablished_hlc=%d\tvia=%s%s%n",
                        entry.status(),
                        entry.nodeId(),
                        hex.formatHex(entry.certHash()),
                        entry.establishedHlc(),
                        entry.establishedVia(),
                        entry.status() == NodeTrustStore.Status.REVOKED
                                ? "\trevoke_reason=" + entry.revokeReason()
                                : "");
            }
        }

        private static void emitJson(PrintWriter out, List<NodeTrustStore.TrustEntry> entries) {
            HexFormat hex = HexFormat.of();
            out.print("{\"count\":");
            out.print(entries.size());
            out.print(",\"entries\":[");
            boolean first = true;
            for (NodeTrustStore.TrustEntry entry : entries) {
                if (!first) {
                    out.print(",");
                }
                out.print("{\"node_id\":\"");
                out.print(entry.nodeId());
                out.print("\",\"cert_hash\":\"");
                out.print(hex.formatHex(entry.certHash()));
                out.print("\",\"status\":\"");
                out.print(entry.status());
                out.print("\",\"established_hlc\":");
                out.print(entry.establishedHlc());
                out.print(",\"established_via\":\"");
                out.print(entry.establishedVia());
                out.print("\"");
                if (entry.status() == NodeTrustStore.Status.REVOKED) {
                    out.print(",\"revoke_reason\":\"");
                    out.print(entry.revokeReason());
                    out.print("\",\"revoked_hlc\":");
                    out.print(entry.revokedHlc());
                }
                out.print("}");
                first = false;
            }
            out.println("]}");
        }
    }

    @Command(
            name = "revoke-node",
            description =
                    "Revoke trust for a node (D46.7). Writes node.trust-revoked(reason="
                            + "\"compromise\") to the local node-trust chain.",
            mixinStandardHelpOptions = true)
    public static final class RevokeNode implements Callable<Integer> {

        @Spec CommandLine.Model.CommandSpec spec;

        @Option(
                names = "--data-dir",
                required = true,
                description = "Node data directory (containing node-trust/log.dat).")
        Path dataDir;

        @Parameters(index = "0", description = "Node id to revoke.")
        String nodeId;

        @Option(
                names = "--confirm",
                required = true,
                description =
                        "Required: explicit confirmation that revocation is intended. Without"
                                + " this flag the command refuses (no accidental revocation).")
        boolean confirm;

        @Override
        public Integer call() throws Exception {
            if (!confirm) {
                spec.commandLine().getErr().println("error: --confirm is required to revoke trust");
                return CommandLine.ExitCode.USAGE;
            }

            NodeIdentity identity = ephemeralIdentity();
            try (NodeTrustLog log =
                    NodeTrustLog.open(dataDir, identity, new HybridLogicalClock())) {
                NodeTrustStore store = NodeTrustStore.build(log);
                List<NodeTrustStore.TrustEntry> matches =
                        store.listActive().stream().filter(e -> e.nodeId().equals(nodeId)).toList();
                if (matches.isEmpty()) {
                    spec.commandLine()
                            .getErr()
                            .println("error: no active entry found for node id '" + nodeId + "'");
                    return CommandLine.ExitCode.USAGE;
                }
                int revoked = 0;
                for (NodeTrustStore.TrustEntry entry : matches) {
                    store.recordRevoked(
                            entry.nodeId(), entry.certHash(), NodeTrustCodec.REASON_COMPROMISE);
                    revoked++;
                }
                PrintWriter out = spec.commandLine().getOut();
                out.printf("revoked %d trust entrie(s) for node '%s'%n", revoked, nodeId);
                out.flush();
            }
            return 0;
        }
    }

    /**
     * The CLI commands manipulate the node-trust log without a real running node. We need a
     * NodeIdentity to sign new revoke events, but we don't have access to the node's actual signing
     * key from the CLI. For v0.1.0 we generate an ephemeral keypair purely so the log append
     * succeeds — the resulting events are signed by a different key than the node's own. Verifiers
     * MUST tolerate this: the trust log's authenticity comes from the chain hash + the surrounding
     * deployment trust, not from per-event signature verification within the local log. Production
     * deployments may want to wire a CLI flag pointing at the node's key file.
     */
    static NodeIdentity ephemeralIdentity() {
        KeyPair kp = new KeyManager().generateKeyPair();
        return NodeIdentity.fromKeyPair(kp);
    }
}
