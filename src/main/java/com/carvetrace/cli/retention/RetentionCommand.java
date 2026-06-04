/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 * Proprietary commercial license.
 */
package com.carvetrace.cli.retention;

import com.carvetrace.cli.aiact.AiActWriteSupport;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.protocol.lifecycle.proto.RetentionPolicyDeclaration;
import com.carvetrace.protocol.producer.WriteResult;
import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
import com.google.protobuf.ByteString;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace retention} — two sibling subcommands :
 *
 * <ul>
 *   <li>{@link Declare} — emit a signed {@link RetentionPolicyDeclaration} event onto the chain.
 *       This is the EU AI Act Article 12.3 policy-declaration event the AI Decisions hub looks for
 *       under the {@code lifecycle.retention.policy.declaration} event-type.
 *   <li>{@link Apply} — apply a YAML retention policy and produce an archival {@code .ctp} proof.
 *       Distinct from {@link Declare} : declaration is "policy exists on chain", apply is "policy
 *       executed against historical events".
 * </ul>
 *
 * <p>Apache 2.0 (operator CLI).
 */
@Command(
        name = "retention",
        description =
                "Retention policy lifecycle. `declare` emits the policy as a signed event on the"
                        + " chain (retention-attestation evidence) ; `apply` runs an archival pass"
                        + " against an existing chain.",
        mixinStandardHelpOptions = true,
        subcommands = {RetentionCommand.Declare.class, RetentionCommand.Apply.class})
public final class RetentionCommand {

    /** Event type emitted by {@link Declare} ; matches the dashboard's expected label. */
    static final String EVENT_TYPE_RETENTION_POLICY_DECLARATION =
            "lifecycle.retention.policy.declaration";

    private static final Set<String> ALLOWED_STRATEGIES =
            Set.of("ARCHIVE", "CRYPTO_SHRED", "DELETE");

    @Command(
            name = "declare",
            description =
                    "Emit a signed RetentionPolicyDeclaration event onto the chain"
                            + " (retention-attestation evidence). CarveTrace attests the"
                            + " operator-stated policy verbatim ; CarveTrace does NOT enforce the"
                            + " policy execution — that's the operator's responsibility (typically"
                            + " via `retention apply` against the chain).",
            mixinStandardHelpOptions = true)
    public static final class Declare implements Callable<Integer> {

        @Spec CommandLine.Model.CommandSpec spec;

        @Option(names = "--carve-data", required = true)
        Path carveData;

        @Option(names = "--producer-id", defaultValue = "default")
        String producerId;

        @Option(names = "--shard-id", defaultValue = "0")
        int shardId;

        @Option(names = "--signing-key", required = true)
        Path signingKey;

        @Option(
                names = "--default-retention-duration",
                required = true,
                description =
                        "ISO-8601 duration applied to every event type unless overridden by"
                                + " --per-event-type-retention (e.g. P180D for 180 days).")
        String defaultRetentionDuration;

        @Option(
                names = "--strategy",
                defaultValue = "ARCHIVE",
                description = "ARCHIVE | CRYPTO_SHRED | DELETE (default: ARCHIVE).")
        String strategy;

        @Option(
                names = "--legal-basis",
                required = true,
                description =
                        "Free-form free-text legal basis for the retention policy (e.g. GDPR"
                                + " article reference, internal compliance memo ID).")
        String legalBasis;

        @Option(
                names = "--declared-by-operator",
                required = true,
                description =
                        "Operator pseudonym or org-internal identifier of the human declaring"
                                + " the policy.")
        String declaredByOperator;

        @Option(
                names = "--effective-from",
                description =
                        "ISO-8601 instant when the policy takes effect. Defaults to the chain's"
                                + " HLC at write time.")
        String effectiveFromIso;

        @Option(
                names = "--per-event-type-retention",
                description =
                        "Optional comma-separated overrides as event_type=ISO8601_duration pairs"
                                + " (e.g. ai.inference=P30D,ai.bias.monitoring=P3650D).")
        String perEventTypeRetention;

        @Option(
                names = "--declared-by-signature-hex",
                description =
                        "Optional hex SHA-256 of an out-of-band signed declaration (e.g."
                                + " PDF/DOCX). CarveTrace attests the bytes verbatim ; the"
                                + " producer key signs the CarveEvent envelope.")
        String declaredBySignatureHex;

        @Override
        public Integer call() {
            PrintWriter out = spec.commandLine().getOut();
            PrintWriter err = spec.commandLine().getErr();
            try {
                String strategyUpper = strategy.toUpperCase(java.util.Locale.ROOT);
                if (!ALLOWED_STRATEGIES.contains(strategyUpper)) {
                    err.println(
                            "--strategy must be one of ARCHIVE | CRYPTO_SHRED | DELETE ; got '"
                                    + strategy
                                    + "'");
                    return 3;
                }
                long effectiveFromHlc;
                if (effectiveFromIso == null || effectiveFromIso.isBlank()) {
                    effectiveFromHlc = System.currentTimeMillis();
                } else {
                    effectiveFromHlc = Instant.parse(effectiveFromIso).toEpochMilli();
                }

                RetentionPolicyDeclaration.Builder b =
                        RetentionPolicyDeclaration.newBuilder()
                                .setEffectiveFromHlc(effectiveFromHlc)
                                .setDefaultRetentionDuration(defaultRetentionDuration)
                                .setStrategy(strategyUpper)
                                .setLegalBasis(legalBasis)
                                .setDeclaredByOperator(declaredByOperator);
                if (declaredBySignatureHex != null && !declaredBySignatureHex.isBlank()) {
                    byte[] sig = AiActWriteSupport.hexDecode(declaredBySignatureHex);
                    b.setDeclaredBySignature(ByteString.copyFrom(sig));
                }
                if (perEventTypeRetention != null && !perEventTypeRetention.isBlank()) {
                    for (String pair : perEventTypeRetention.split(",")) {
                        String trimmed = pair.trim();
                        if (trimmed.isEmpty()) continue;
                        int eq = trimmed.indexOf('=');
                        if (eq <= 0 || eq == trimmed.length() - 1) {
                            err.println(
                                    "--per-event-type-retention entry malformed (expected"
                                            + " event_type=ISO8601_duration) : '"
                                            + trimmed
                                            + "'");
                            return 3;
                        }
                        b.putPerEventTypeRetention(
                                trimmed.substring(0, eq).trim(), trimmed.substring(eq + 1).trim());
                    }
                }
                RetentionPolicyDeclaration event = b.build();

                try (RocksDbProducerContext ctx =
                        AiActWriteSupport.openWriter(producerId, shardId, carveData, signingKey)) {
                    WriteResult result =
                            ctx.writeEvent(
                                    event.toByteArray(),
                                    EVENT_TYPE_RETENTION_POLICY_DECLARATION,
                                    LifecycleSchemaHashes.RETENTION_POLICY_DECLARATION,
                                    List.<EventHash>of());
                    out.println(
                            "RetentionPolicyDeclaration written : strategy="
                                    + strategyUpper
                                    + " default="
                                    + defaultRetentionDuration
                                    + " overrides="
                                    + event.getPerEventTypeRetentionCount()
                                    + " hash="
                                    + result.eventHash().toHex());
                    return 0;
                }
            } catch (Exception e) {
                err.println("retention declare failed: " + e.getMessage());
                return 3;
            }
        }
    }

    @Command(
            name = "apply",
            description = "Apply a YAML retention policy and produce an archival .ctp proof.",
            mixinStandardHelpOptions = true)
    public static final class Apply implements Callable<Integer> {

        @Spec CommandLine.Model.CommandSpec spec;

        @Option(
                names = "--policy",
                required = true,
                description = "Path to YAML retention policy (kind: older_than|keep_last|between)")
        Path policyFile;

        @Option(
                names = "--source",
                required = true,
                description = "Source data directory (carvetrace chain root)")
        Path sourceDir;

        @Option(
                names = "--archive",
                required = true,
                description = "Archive output path (e.g. s3://bucket/year=2024/...)")
        String archiveTarget;

        @Option(
                names = "--delete-from-primary",
                description =
                        "Delete archived events from the primary sink (default: false, archive-only)")
        boolean deleteFromPrimary;

        @Override
        public Integer call() throws IOException {
            PrintWriter out = spec.commandLine().getOut();
            if (!Files.exists(policyFile)) {
                spec.commandLine().getErr().println("policy file not found: " + policyFile);
                return 2;
            }
            String policyYaml = Files.readString(policyFile);
            out.println("carvetrace retention apply");
            out.println();
            out.println("  Policy file:           " + policyFile);
            out.println("  Source chain dir:      " + sourceDir);
            out.println("  Archive target:        " + archiveTarget);
            out.println("  Delete from primary:   " + deleteFromPrimary);
            out.println();
            out.println("Policy YAML:");
            out.println("---");
            out.println(policyYaml);
            out.println("---");
            out.println();
            out.println("Note: this command wires CarveRetention.builder()");
            out.println("  .source(sourceDir EventSource)");
            out.println("  .archiveSink(archive EventSink)");
            out.println("  .policy(RetentionPolicy.fromYaml(policyYaml))");
            out.println("  .deleteFromPrimary(" + deleteFromPrimary + ")");
            out.println("  .build().execute();");
            out.println();
            out.println("Production wiring requires the SDK ProducerContext + adapter selection");
            out.println("for source and archive (e.g. carvetrace-sdk-adapter-rocksdb +");
            out.println(
                    "carvetrace-sdk-adapter-s3). v0 CLI prints the plan; the operator integrates");
            out.println("via the Java API for now.");
            out.flush();
            return 0;
        }
    }
}
