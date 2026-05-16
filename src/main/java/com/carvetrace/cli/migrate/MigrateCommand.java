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
package com.carvetrace.cli.migrate;

import com.carvetrace.proto.migration.CarvetraceMigrationServiceGrpc;
import com.carvetrace.proto.migration.MigrationProgress;
import com.carvetrace.proto.migration.MigrationRequest;
import io.etcd.jetcd.ByteSequence;
import io.etcd.jetcd.Client;
import io.etcd.jetcd.KeyValue;
import io.etcd.jetcd.kv.GetResponse;
import io.grpc.ManagedChannel;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Iterator;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.TimeUnit;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParentCommand;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace migrate} — fenced producer-handover operations (T15, prompt 04.05).
 *
 * <p>The single subcommand {@code producer} starts a migration on the source node. The CLI:
 *
 * <ol>
 *   <li>Resolves {@code --from} and {@code --to} node-ids via etcd at {@code
 *       /carvetrace/cluster/nodes/{nodeId}}.
 *   <li>Opens a gRPC stream to the source's {@code Migrate} endpoint.
 *   <li>Prints each {@link MigrationProgress} state transition until the stream completes.
 * </ol>
 *
 * <p>Exit codes: {@code 0} on COMPLETE, {@code 3} on FAILED, {@code 4} when an endpoint can't be
 * resolved, {@code 5} on gRPC transport failure, {@code 2} on flag-validation errors.
 */
@Command(
        name = "migrate",
        description = "Move a producer's primary role between nodes (fenced handover).",
        subcommands = {MigrateCommand.Producer.class},
        mixinStandardHelpOptions = true)
public final class MigrateCommand implements Runnable {

    @Spec CommandLine.Model.CommandSpec spec;

    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getOut());
    }

    @Command(
            name = "producer",
            description = "Migrate a producer from --from node to --to node.",
            mixinStandardHelpOptions = true)
    static final class Producer implements Callable<Integer> {

        @ParentCommand MigrateCommand parent;

        @Option(
                names = "--producer",
                required = true,
                description = "Producer being migrated.",
                defaultValue = "${env:CARVETRACE_PRODUCER}")
        String producerId;

        @Option(
                names = "--from",
                required = true,
                description = "Source node id (must currently hold primary).")
        String fromNode;

        @Option(
                names = "--to",
                required = true,
                description = "Target node id (will hold primary on COMPLETE).")
        String toNode;

        @Option(
                names = "--etcd",
                description =
                        "etcd client endpoint(s). Repeat for multiple. Defaults to CARVETRACE_ETCD env"
                                + " var.",
                split = ",",
                defaultValue = "${env:CARVETRACE_ETCD}")
        List<String> etcdEndpoints;

        @Option(
                names = "--timeout",
                description = "Per-migration deadline. Default 5m.",
                defaultValue = "5m")
        Duration timeout;

        @Override
        public Integer call() {
            PrintWriter out = parent.spec.commandLine().getOut();
            PrintWriter err = parent.spec.commandLine().getErr();

            if (etcdEndpoints == null || etcdEndpoints.isEmpty()) {
                err.println(
                        "error: --etcd is required (or set CARVETRACE_ETCD, e.g."
                                + " http://127.0.0.1:2379)");
                return 2;
            }
            if (timeout.isZero() || timeout.isNegative()) {
                err.println("error: --timeout must be positive");
                return 2;
            }

            String[] endpoints = etcdEndpoints.toArray(new String[0]);
            try (Client etcd = Client.builder().endpoints(endpoints).build()) {
                Optional<String> sourceEndpoint = lookupNodeEndpoint(etcd, fromNode);
                if (sourceEndpoint.isEmpty()) {
                    err.println(
                            "error: source node '"
                                    + fromNode
                                    + "' has no endpoint registered at"
                                    + " /carvetrace/cluster/nodes/"
                                    + fromNode);
                    return 4;
                }
                Optional<String> targetEndpoint = lookupNodeEndpoint(etcd, toNode);
                if (targetEndpoint.isEmpty()) {
                    err.println(
                            "error: target node '"
                                    + toNode
                                    + "' has no endpoint registered at"
                                    + " /carvetrace/cluster/nodes/"
                                    + toNode);
                    return 4;
                }
                return runMigrate(out, err, sourceEndpoint.get(), targetEndpoint.get());
            } catch (Exception e) {
                err.println("error: " + e.getClass().getSimpleName() + ": " + e.getMessage());
                return 5;
            }
        }

        private int runMigrate(
                PrintWriter out, PrintWriter err, String sourceEndpoint, String targetEndpoint) {
            ManagedChannel channel = openChannel(sourceEndpoint);
            try {
                CarvetraceMigrationServiceGrpc.CarvetraceMigrationServiceBlockingStub stub =
                        CarvetraceMigrationServiceGrpc.newBlockingStub(channel)
                                .withDeadlineAfter(
                                        timeout.plusSeconds(30).toSeconds(), TimeUnit.SECONDS);

                MigrationRequest request =
                        MigrationRequest.newBuilder()
                                .setProducerId(producerId)
                                .setSourceNodeId(fromNode)
                                .setTargetNodeId(toNode)
                                .setTargetEndpoint(targetEndpoint)
                                .setTimeoutSeconds(timeout.toSeconds())
                                .build();

                Iterator<MigrationProgress> stream = stub.migrate(request);
                MigrationProgress last = null;
                while (stream.hasNext()) {
                    MigrationProgress p = stream.next();
                    last = p;
                    out.println(formatProgress(p));
                    out.flush();
                }
                if (last == null) {
                    err.println("error: migration produced no progress events");
                    return 5;
                }
                if (last.getState() == MigrationProgress.State.STATE_COMPLETE) {
                    return 0;
                }
                if (last.getState() == MigrationProgress.State.STATE_FAILED) {
                    err.println("error: migration FAILED: " + last.getDetail());
                    return 3;
                }
                err.println("error: migration ended in unexpected state " + last.getState());
                return 5;
            } finally {
                channel.shutdownNow();
            }
        }

        private static Optional<String> lookupNodeEndpoint(Client etcd, String nodeId)
                throws Exception {
            ByteSequence key =
                    ByteSequence.from(
                            ("/carvetrace/cluster/nodes/" + nodeId)
                                    .getBytes(StandardCharsets.UTF_8));
            GetResponse resp = etcd.getKVClient().get(key).get();
            if (resp.getCount() == 0) {
                return Optional.empty();
            }
            KeyValue kv = resp.getKvs().get(0);
            return Optional.of(kv.getValue().toString(StandardCharsets.UTF_8));
        }

        private static ManagedChannel openChannel(String endpoint) {
            int colon = endpoint.lastIndexOf(':');
            if (colon < 0) {
                throw new IllegalArgumentException("invalid endpoint: " + endpoint);
            }
            String host = endpoint.substring(0, colon);
            int port = Integer.parseInt(endpoint.substring(colon + 1));
            return NettyChannelBuilder.forAddress(host, port).usePlaintext().build();
        }

        private static String formatProgress(MigrationProgress p) {
            StringBuilder sb = new StringBuilder();
            sb.append(p.getState().name());
            if (!p.getDetail().isEmpty()) {
                sb.append(" — ").append(p.getDetail());
            }
            if (p.getEventsTransferred() > 0) {
                sb.append(" [events=").append(p.getEventsTransferred()).append(']');
            }
            if (p.getGenerationAfter() > 0) {
                sb.append(" [gen=").append(p.getGenerationAfter()).append(']');
            }
            return sb.toString();
        }
    }
}
