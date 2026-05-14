/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 *
 * This file is part of Onde commercial software.
 * Use is governed by the proprietary license at the repository root
 * (see LICENSE file). Commercial license terms apply.
 *
 * Unauthorized copying, distribution, modification, or use of this
 * file, via any medium, is strictly prohibited.
 */
package io.carvetrace.cli.cluster;

import java.io.PrintWriter;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code onde cluster join} — operator-side helper for adding a new node to an existing cluster per
 * D46.4 (prompt 09.10). v0.1.0 implements this as a guidance command rather than a network fetch:
 * the actual trust establishment happens at first mTLS handshake when both nodes have {@code
 * clusterJoinAllowed=true}; the operator pattern is to flip the flag, start the new node, verify
 * trust established, then flip the flag back.
 *
 * <p>Future versions (post-v0.1.0) may add a real RPC-driven log fetch + replay path. The substrate
 * is in place — {@link io.onde.store.internal.crypto.NodeTrustLog#appendExternal} accepts pre-built
 * events from peers — but the gRPC service surface for cluster-wide trust log replication is not in
 * v0.1.0 scope.
 */
@Command(
        name = "cluster",
        description = "Cluster-management commands.",
        mixinStandardHelpOptions = true,
        subcommands = {ClusterCommand.Join.class, ClusterCommand.Status.class})
public final class ClusterCommand {

    @Command(
            name = "join",
            description =
                    "Print the operator runbook for joining this node to an existing cluster"
                            + " (D46.4).",
            mixinStandardHelpOptions = true)
    public static final class Join implements Callable<Integer> {

        @Spec CommandLine.Model.CommandSpec spec;

        @Option(
                names = "--bootstrap",
                required = true,
                description =
                        "host:port of an existing cluster node to bootstrap from (used in the"
                                + " printed runbook).")
        String bootstrap;

        @Override
        public Integer call() {
            PrintWriter out = spec.commandLine().getOut();
            out.println("Cluster join runbook (D46.4):");
            out.println();
            out.printf("  1. On the bootstrap node (%s):%n", bootstrap);
            out.println("       Set tlsConfig.clusterJoinAllowed=true and restart the node.");
            out.println();
            out.println("  2. On THIS node:");
            out.println(
                    "       Set tlsConfig.clusterJoinAllowed=true and start the node with"
                            + " tlsEnabled=true.");
            out.println(
                    "       Initiate any cluster RPC against the bootstrap node — the mTLS"
                            + " handshake establishes mutual trust on first contact (TOFC) and"
                            + " writes node.trust-established events to both nodes' trust"
                            + " chains.");
            out.println();
            out.println("  3. Verify trust on both sides:");
            out.println("       onde trust list-nodes --data-dir <data-dir>");
            out.println();
            out.println("  4. After trust is established on both sides:");
            out.println(
                    "       Flip tlsConfig.clusterJoinAllowed=false on BOTH nodes (closes the"
                            + " TOFC window — only previously-trusted peers connect from now"
                            + " on).");
            out.println();
            out.println(
                    "Note: v0.1.0 does not yet automate the join via a network RPC. The mTLS"
                            + " handshake itself is the join mechanism (D46.2 strategy +"
                            + " D46.4).");
            out.flush();
            return 0;
        }
    }

    /**
     * F-STORE-QUERY-ERGONOMICS item 11 — {@code onde cluster status}. Prints a snapshot of the
     * cluster registry (primary + backups), the per-node {@code NodeHealthMode} values from the
     * Phi-accrual heartbeat path, and the per-producer last-replication HLC.
     *
     * <p>v0.1.x ships a guided/runbook variant — the etcd-coordination + Heartbeat RPC
     * orchestration end-to-end is deferred to a follow-up. The runbook below points operators
     * at the equivalent direct invocations they can run today against
     * {@code OndeNodeService.Heartbeat} and the trust list.
     */
    @Command(
            name = "status",
            description =
                    "Print a cluster status snapshot: registered nodes, per-node health, last"
                            + " replication HLC. v0.1.x is a runbook helper; full RPC-driven"
                            + " orchestration ships in v0.1.x+.",
            mixinStandardHelpOptions = true)
    public static final class Status implements Callable<Integer> {

        @Spec CommandLine.Model.CommandSpec spec;

        @Option(
                names = "--etcd",
                required = true,
                description = "etcd endpoint (e.g. http://etcd.local:2379)")
        String etcd;

        @Option(
                names = "--producer",
                required = true,
                description = "Producer id whose cluster status to inspect")
        String producer;

        @Option(
                names = "--json",
                description = "Emit machine-readable JSON instead of the runbook prose")
        boolean json;

        @Override
        public Integer call() {
            PrintWriter out = spec.commandLine().getOut();
            if (json) {
                out.println(
                        "{\"deferred\":true,\"reason\":\"v0.1.x runbook only — full"
                                + " etcd-driven cluster status RPC orchestration is a"
                                + " v0.1.x+ follow-up\","
                                + "\"producer\":\""
                                + producer.replace("\"", "\\\"")
                                + "\",\"etcd\":\""
                                + etcd.replace("\"", "\\\"")
                                + "\",\"runbook_url\":\"onde-store/docs/operations.md\"}");
                out.flush();
                return 0;
            }
            out.println("Cluster status runbook (F-STORE-QUERY-ERGONOMICS item 11):");
            out.println();
            out.printf("  Producer: %s%n", producer);
            out.printf("  etcd:     %s%n", etcd);
            out.println();
            out.println(
                    "  v0.1.x ships this command as a runbook helper. The end-to-end RPC");
            out.println(
                    "  orchestration (etcd registry list + per-node Heartbeat dial + HLC");
            out.println(
                    "  skew aggregation) is a follow-up. To inspect the cluster today:");
            out.println();
            out.println("  1. List registered nodes via etcd:");
            out.printf(
                    "       etcdctl --endpoints=%s get --prefix /onde/producers/%s/%n",
                    etcd, producer);
            out.println();
            out.println("  2. Identify the primary:");
            out.printf(
                    "       etcdctl --endpoints=%s get /onde/producers/%s/primary%n",
                    etcd, producer);
            out.println();
            out.println(
                    "  3. Probe each node's health by running an mTLS heartbeat from your");
            out.println(
                    "     workstation OR by reading prometheus metrics (the Onde node exposes");
            out.println(
                    "     onde_node_health_mode {OPERATIONAL/READ_ONLY/FAILED} per the");
            out.println(
                    "     Phi-accrual detector).");
            out.println();
            out.println("  4. Last-replication HLC per backup:");
            out.println(
                    "       Read the prometheus metric onde_replication_last_hlc{node=...}");
            out.println(
                    "     or query each backup node's Heartbeat RPC directly via grpcurl.");
            out.println();
            out.println(
                    "  See onde-store/docs/operations.md for the full operator runbook.");
            out.println();
            out.println(
                    "Note: full RPC-driven 'cluster status' lands in a follow-up. The");
            out.println(
                    "underlying primitives (NodeHealthMode, Heartbeat HLC merge, etcd");
            out.println(
                    "primary/backup registry) all exist today; the orchestration is the");
            out.println("missing piece.");
            out.flush();
            return 0;
        }
    }
}
