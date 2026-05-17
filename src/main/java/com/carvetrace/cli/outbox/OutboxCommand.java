/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 *
 * This file is part of CarveTrace commercial software.
 * Use is governed by the proprietary license at the repository root
 * (see LICENSE file).
 */
package com.carvetrace.cli.outbox;

import java.io.PrintWriter;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Timestamp;
import java.util.Arrays;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParentCommand;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace outbox} — operator-facing maintenance subcommands for the v0.2.8
 * outbox-integrity surface. v0.2.11 ships the {@code rotate-mac} subcommand ; further outbox
 * tooling (compact, vacuum) lands as it becomes useful.
 */
@Command(
        name = "outbox",
        description =
                "Outbox maintenance tooling (v0.2.8+ row-integrity). v0.2.11 subcommand :"
                        + " rotate-mac.",
        subcommands = {OutboxCommand.RotateMac.class},
        mixinStandardHelpOptions = true)
public final class OutboxCommand implements Runnable {

    @Spec CommandLine.Model.CommandSpec spec;

    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getOut());
    }

    @Command(
            name = "rotate-mac",
            description =
                    "Re-stamp every row in the carvetrace_outbox table with a new HMAC secret."
                            + " Reads the old + new secrets from env vars (NEVER pass secrets on"
                            + " the command line). The producer SHOULD be paused while this runs.",
            mixinStandardHelpOptions = true)
    public static final class RotateMac implements Callable<Integer> {

        @ParentCommand OutboxCommand parent;

        @Option(names = "--jdbc-url", required = true, description = "Outbox database JDBC URL.")
        String jdbcUrl;

        @Option(names = "--jdbc-user", required = true, description = "Outbox database username.")
        String jdbcUser;

        @Option(
                names = "--jdbc-password-env",
                required = true,
                description =
                        "Name of env var holding the JDBC password. Never pass the password on the"
                                + " command line.")
        String jdbcPasswordEnv;

        @Option(
                names = "--old-secret-env",
                required = true,
                description = "Env var holding the OLD HMAC secret currently stamped on rows.")
        String oldSecretEnv;

        @Option(
                names = "--new-secret-env",
                required = true,
                description = "Env var holding the NEW HMAC secret to stamp.")
        String newSecretEnv;

        @Option(
                names = "--dry-run",
                description =
                        "Verify every row's MAC under the old secret without writing the new MAC.")
        boolean dryRun;

        @Option(
                names = "--batch-size",
                description = "Rows per fetch (default 500).",
                defaultValue = "500")
        int batchSize;

        @Override
        public Integer call() {
            PrintWriter out = parent.spec.commandLine().getOut();
            PrintWriter err = parent.spec.commandLine().getErr();
            String pwd = System.getenv(jdbcPasswordEnv);
            if (pwd == null) {
                err.println("error: env var " + jdbcPasswordEnv + " is unset.");
                return 1;
            }
            byte[] oldSecret = readSecret(oldSecretEnv, err);
            byte[] newSecret = readSecret(newSecretEnv, err);
            if (oldSecret == null || newSecret == null) return 1;
            long scanned = 0;
            long legacySkipped = 0;
            long verifiedAndRotated = 0;
            long mismatches = 0;
            try (Connection conn = DriverManager.getConnection(jdbcUrl, jdbcUser, pwd)) {
                conn.setAutoCommit(false);
                try (PreparedStatement select =
                                conn.prepareStatement(
                                        "SELECT id, created_at, payload, event_type, producer_id,"
                                                + " integrity_mac FROM carvetrace_outbox ORDER BY id");
                        ResultSet rs = select.executeQuery()) {
                    rs.setFetchSize(batchSize);
                    try (PreparedStatement update =
                            conn.prepareStatement(
                                    "UPDATE carvetrace_outbox SET integrity_mac = ? WHERE id ="
                                            + " ?")) {
                        while (rs.next()) {
                            scanned++;
                            long id = rs.getLong("id");
                            Timestamp createdAt = rs.getTimestamp("created_at");
                            byte[] payload = rs.getBytes("payload");
                            String eventType = rs.getString("event_type");
                            String producerId = rs.getString("producer_id");
                            byte[] currentMac = rs.getBytes("integrity_mac");
                            if (currentMac == null || isAllZero(currentMac)) {
                                legacySkipped++;
                                continue;
                            }
                            long createdMs =
                                    createdAt == null ? 0L : createdAt.toInstant().toEpochMilli();
                            byte[] preimage =
                                    OutboxMacPreimage.preimage(
                                            id, createdMs, payload, eventType, producerId);
                            byte[] expected = OutboxMacPreimage.hmac(oldSecret, preimage);
                            if (!MessageDigest.isEqual(expected, currentMac)) {
                                mismatches++;
                                err.println(
                                        "row id="
                                                + id
                                                + " : MAC mismatch under old secret ; LEAVING"
                                                + " UNCHANGED (suspected TAMPERED).");
                                continue;
                            }
                            if (!dryRun) {
                                byte[] newMac = OutboxMacPreimage.hmac(newSecret, preimage);
                                update.setBytes(1, newMac);
                                update.setLong(2, id);
                                update.executeUpdate();
                            }
                            verifiedAndRotated++;
                        }
                    }
                }
                if (!dryRun) conn.commit();
            } catch (Exception e) {
                err.println("error: " + e.getClass().getSimpleName() + ": " + e.getMessage());
                return 2;
            }
            out.println("Outbox MAC rotation");
            out.println("  JDBC URL              : " + jdbcUrl);
            out.println("  Dry run               : " + dryRun);
            out.println("  Rows scanned          : " + scanned);
            out.println("  Legacy rows skipped   : " + legacySkipped);
            out.println("  Verified + rotated    : " + verifiedAndRotated);
            out.println("  MAC mismatches (left  ");
            out.println("    untouched)          : " + mismatches);
            return mismatches > 0 ? 1 : 0;
        }

        private static byte[] readSecret(String envName, PrintWriter err) {
            String s = System.getenv(envName);
            if (s == null || s.isBlank()) {
                err.println("error: env var " + envName + " is unset or empty.");
                return null;
            }
            if (s.length() < 16) {
                err.println(
                        "error: secret from "
                                + envName
                                + " is only "
                                + s.length()
                                + " chars ; 16+ required.");
                return null;
            }
            return s.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        }

        private static boolean isAllZero(byte[] b) {
            byte[] zero = new byte[b.length];
            return Arrays.equals(b, zero);
        }
    }
}
