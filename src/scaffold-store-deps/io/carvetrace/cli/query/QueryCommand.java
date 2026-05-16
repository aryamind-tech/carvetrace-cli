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
package com.carvetrace.cli.query;

import com.carvetrace.store.internal.index.RocksDbIndex;
import com.carvetrace.store.query.QueryBuilder;
import com.carvetrace.store.query.QueryResult;
import java.io.PrintWriter;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace query} — query the embedded index for primary-event hashes (D45.4, prompt 09.09).
 * Direct on-disk access to a producer's RocksDB index; same pattern as {@code carvetrace tag}, {@code
 * carvetrace migrate}: the CLI assumes the producer is offline (RocksDB allows only one process to hold
 * an open DB).
 *
 * <h2>Examples</h2>
 *
 * <pre>{@code
 * carvetrace query --data-dir /var/lib/carvetrace/data \
 *            --producer payments \
 *            --type payment.processed \
 *            --from 1700000000000000 \
 *            --to   1700001000000000
 *
 * carvetrace query --data-dir /var/lib/carvetrace/data \
 *            --producer payments \
 *            --schema $(echo -n "payment-v1" | sha256sum | cut -c1-64) \
 *            --from 1700000000000000 \
 *            --to   1700001000000000
 *
 * carvetrace query --data-dir /var/lib/carvetrace/data \
 *            --producer payments \
 *            --from-seq 100 \
 *            --to-seq 199
 * }</pre>
 *
 * <h2>Output</h2>
 *
 * <p>Default: lowercase hex hashes, one per line. With {@code --json}: structured envelope
 * containing the hashes plus the filter that produced them.
 */
@Command(
        name = "query",
        description =
                "Query the embedded index for primary-event hashes by type, schema, or sequence.",
        mixinStandardHelpOptions = true)
public final class QueryCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(
            names = "--data-dir",
            required = true,
            description = "Producer data directory (root containing the producer's index/).")
    Path dataDir;

    @Option(
            names = "--producer",
            required = true,
            description = "Producer ID — selects which producer's index to query.")
    String producer;

    @Option(
            names = "--type",
            description =
                    "Filter: event type (e.g. 'payment.processed'). Pairs with --from / --to.")
    String eventType;

    @Option(
            names = "--schema",
            description =
                    "Filter: 64-char lowercase-hex schema fingerprint. Pairs with --from / --to.")
    String schemaHashHex;

    @Option(names = "--from", description = "Inclusive HLC lower bound. Default: no lower bound.")
    Long fromHlc;

    @Option(names = "--to", description = "Inclusive HLC upper bound. Default: no upper bound.")
    Long toHlc;

    @Option(
            names = "--from-seq",
            description = "Filter: producer sequence lower bound (pairs with --to-seq).")
    Long fromSeq;

    @Option(
            names = "--to-seq",
            description = "Filter: producer sequence upper bound (pairs with --from-seq).")
    Long toSeq;

    @Option(names = "--json", description = "Emit JSON envelope instead of plain hex lines.")
    boolean json;

    @Override
    public Integer call() throws Exception {
        Path indexDir = resolveIndexDir(dataDir, producer);
        try (RocksDbIndex idx = new RocksDbIndex(indexDir)) {
            QueryBuilder builder = new QueryBuilder(idx);

            if (eventType != null) {
                builder.eventType(eventType);
            }
            if (schemaHashHex != null) {
                byte[] schemaHash;
                try {
                    schemaHash = HexFormat.of().parseHex(schemaHashHex);
                } catch (IllegalArgumentException e) {
                    return userError("--schema must be a 64-char lowercase hex string");
                }
                builder.schemaHash(schemaHash);
            }
            if (fromHlc != null) {
                builder.fromHlc(fromHlc);
            }
            if (toHlc != null) {
                builder.toHlc(toHlc);
            }
            if (fromSeq != null) {
                builder.fromSeq(fromSeq);
            }
            if (toSeq != null) {
                builder.toSeq(toSeq);
            }

            QueryResult result;
            try {
                result = builder.execute();
            } catch (IllegalArgumentException e) {
                return userError(e.getMessage());
            }

            PrintWriter out = spec.commandLine().getOut();
            if (json) {
                emitJson(out, result);
            } else {
                emitPlain(out, result);
            }
            out.flush();
            return 0;
        }
    }

    private static Path resolveIndexDir(Path dataDir, String producer) {
        // Convention: <data-dir>/<producer>/index/
        return dataDir.resolve(producer).resolve("index");
    }

    private static void emitPlain(PrintWriter out, QueryResult result) {
        HexFormat hex = HexFormat.of();
        for (byte[] hash : result) {
            out.println(hex.formatHex(hash));
        }
    }

    private static void emitJson(PrintWriter out, QueryResult result) {
        HexFormat hex = HexFormat.of();
        out.print("{\"filter\":\"");
        out.print(result.filter().name());
        out.print("\",\"count\":");
        out.print(result.size());
        out.print(",\"hashes\":[");
        boolean first = true;
        for (byte[] hash : result) {
            if (!first) {
                out.print(",");
            }
            out.print("\"");
            out.print(hex.formatHex(hash));
            out.print("\"");
            first = false;
        }
        out.println("]}");
    }

    private int userError(String message) {
        spec.commandLine().getErr().println("error: " + message);
        return CommandLine.ExitCode.USAGE;
    }
}
