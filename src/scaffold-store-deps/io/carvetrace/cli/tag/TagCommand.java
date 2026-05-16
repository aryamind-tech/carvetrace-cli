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
package com.carvetrace.cli.tag;

import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.tag.CarveTag;
import com.carvetrace.protocol.tag.TagAlreadyExistsException;
import com.carvetrace.store.crypto.KeyManager;
import com.carvetrace.store.producer.ProducerContext;
import com.carvetrace.store.tag.TagRegistry;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParentCommand;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace tag} — semantic-tag operations for regulatory checkpoints (T17, prompt 04.02).
 *
 * <p>Tags name significant points in history: year-end snapshots, audit completions, policy
 * changes. Each tag is an immutable, signed event on the reserved {@code tags/<producerId>} chain;
 * once created, the (name, target) binding cannot change — corrections are recorded by publishing a
 * new tag with a new name.
 *
 * <p>Three subcommands:
 *
 * <ul>
 *   <li>{@code create} — append a new tag to the producer's tags chain
 *   <li>{@code list} — enumerate every tag the producer has created
 *   <li>{@code show} — look up one tag by name
 * </ul>
 *
 * <p>All three commands take {@code --producer} and {@code --data-dir} so the CLI can locate the
 * on-disk chain. {@code create} additionally requires {@code --sign-with} — the operator's private
 * key — because tags carry a chain-level ECDSA signature that proves authorship.
 */
@Command(
        name = "tag",
        description = "Create, list, and inspect semantic tags on a producer's tags chain.",
        subcommands = {TagCommand.Create.class, TagCommand.ListCmd.class, TagCommand.Show.class},
        mixinStandardHelpOptions = true)
public final class TagCommand implements Runnable {

    /**
     * Default shard for single-shard producers — week-1 wiring. Will be exposed when sharding
     * lands.
     */
    static final int DEFAULT_SHARD = 0;

    /**
     * Default segment size when opening a producer context — matches {@link
     * ProducerContext#DEFAULT_SEGMENT_SIZE}.
     */
    static final long DEFAULT_SEGMENT_SIZE = ProducerContext.DEFAULT_SEGMENT_SIZE;

    @Spec CommandLine.Model.CommandSpec spec;

    @Override
    public void run() {
        // No subcommand specified — show the usage screen rather than an opaque error.
        spec.commandLine().usage(spec.commandLine().getOut());
    }

    // -------------------------------------------------------------------------
    // create
    // -------------------------------------------------------------------------

    @Command(
            name = "create",
            description = "Create a new tag pinning (chain, hash) under a human name.",
            mixinStandardHelpOptions = true)
    static final class Create implements Callable<Integer> {

        @ParentCommand TagCommand parent;

        @Option(
                names = "--name",
                required = true,
                description = "Tag name (≤64 chars, alphanumeric + dashes).")
        String name;

        @Option(
                names = {"--chain", "--target-chain"},
                required = true,
                description = "ProducerId of the chain being tagged (e.g. payments).")
        String targetChain;

        @Option(
                names = "--hash",
                required = true,
                description = "Target event hash — 64 lowercase hex characters.")
        String targetHashHex;

        @Option(names = "--note", description = "Optional human description (≤4 KiB UTF-8).")
        String note;

        @Option(
                names = "--sign-with",
                required = true,
                description = "Path to the tagger's encrypted PKCS#8 private key.")
        Path privateKeyFile;

        @Option(
                names = "--public-key",
                description =
                        "Path to the tagger's public key. Defaults to <sign-with>.pub if omitted.")
        Path publicKeyFile;

        @Option(
                names = "--producer",
                required = true,
                description = "Tagger's producerId — names the tags/<X> chain entries land in.",
                defaultValue = "${env:CARVETRACE_PRODUCER}")
        String producerId;

        @Option(
                names = "--data-dir",
                required = true,
                description = "Base data directory (sibling chains live under <data-dir>/tags/).",
                defaultValue = "${env:CARVETRACE_DATA_DIR}")
        Path dataDir;

        @Option(
                names = "--key-passphrase",
                description =
                        "Passphrase for the encrypted private key. Defaults to the"
                                + " CARVETRACE_KEY_PASSPHRASE env var.",
                interactive = true,
                defaultValue = "${env:CARVETRACE_KEY_PASSPHRASE}",
                arity = "0..1")
        char[] passphrase;

        @Override
        public Integer call() throws Exception {
            PrintWriter out = parent.spec.commandLine().getOut();
            PrintWriter err = parent.spec.commandLine().getErr();

            byte[] targetHashBytes;
            try {
                targetHashBytes = parseHexHash(targetHashHex);
            } catch (IllegalArgumentException e) {
                err.println("error: " + e.getMessage());
                return 2;
            }

            if (passphrase == null || passphrase.length == 0) {
                err.println(
                        "error: --key-passphrase is required (or set CARVETRACE_KEY_PASSPHRASE,"
                                + " or omit the value to be prompted interactively)");
                return 2;
            }

            Path effectivePublicKey =
                    publicKeyFile != null ? publicKeyFile : siblingPublicKey(privateKeyFile);
            if (!Files.isRegularFile(effectivePublicKey)) {
                err.println(
                        "error: public key not found at "
                                + effectivePublicKey
                                + " (pass --public-key to override)");
                return 2;
            }

            KeyPair keyPair = loadKeyPair(privateKeyFile, effectivePublicKey, passphrase);
            try (ProducerContext producer =
                    ProducerContext.open(
                            dataDir, producerId, DEFAULT_SHARD, DEFAULT_SEGMENT_SIZE, keyPair)) {
                TagRegistry tags = producer.tags();
                try {
                    CarveTag tag =
                            tags.create(name, targetChain, new EventHash(targetHashBytes), note);
                    out.println(formatTagCreated(tag));
                    return 0;
                } catch (TagAlreadyExistsException e) {
                    err.println("error: " + e.getMessage());
                    return 3;
                } catch (IllegalArgumentException e) {
                    err.println("error: " + e.getMessage());
                    return 2;
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // list
    // -------------------------------------------------------------------------

    @Command(
            name = "list",
            description = "List every tag this producer has created.",
            mixinStandardHelpOptions = true)
    static final class ListCmd implements Callable<Integer> {

        @ParentCommand TagCommand parent;

        @Option(
                names = "--producer",
                required = true,
                description = "Producer whose tags chain to list.",
                defaultValue = "${env:CARVETRACE_PRODUCER}")
        String producerId;

        @Option(
                names = "--data-dir",
                required = true,
                description = "Base data directory.",
                defaultValue = "${env:CARVETRACE_DATA_DIR}")
        Path dataDir;

        @Override
        public Integer call() throws Exception {
            PrintWriter out = parent.spec.commandLine().getOut();
            // List/show are read-only — a fresh keypair is sufficient because we never sign,
            // and the on-disk tag events were signed at create time with the operator's real key.
            KeyPair keyPair = new KeyManager().generateKeyPair();
            try (ProducerContext producer =
                    ProducerContext.open(
                            dataDir, producerId, DEFAULT_SHARD, DEFAULT_SEGMENT_SIZE, keyPair)) {
                List<CarveTag> all = producer.tags().list();
                if (all.isEmpty()) {
                    out.println("(no tags)");
                    return 0;
                }
                for (CarveTag tag : all) {
                    out.println(formatTagRow(tag));
                }
                return 0;
            }
        }
    }

    // -------------------------------------------------------------------------
    // show
    // -------------------------------------------------------------------------

    @Command(name = "show", description = "Look up a tag by name.", mixinStandardHelpOptions = true)
    static final class Show implements Callable<Integer> {

        @ParentCommand TagCommand parent;

        @Option(names = "--name", required = true, description = "Tag name to look up.")
        String name;

        @Option(
                names = "--producer",
                required = true,
                description = "Producer whose tags chain to search.",
                defaultValue = "${env:CARVETRACE_PRODUCER}")
        String producerId;

        @Option(
                names = "--data-dir",
                required = true,
                description = "Base data directory.",
                defaultValue = "${env:CARVETRACE_DATA_DIR}")
        Path dataDir;

        @Override
        public Integer call() throws Exception {
            PrintWriter out = parent.spec.commandLine().getOut();
            PrintWriter err = parent.spec.commandLine().getErr();
            KeyPair keyPair = new KeyManager().generateKeyPair();
            try (ProducerContext producer =
                    ProducerContext.open(
                            dataDir, producerId, DEFAULT_SHARD, DEFAULT_SEGMENT_SIZE, keyPair)) {
                Optional<CarveTag> resolved = producer.tags().lookup(name);
                if (resolved.isEmpty()) {
                    err.println("error: no tag named '" + name + "' on producer " + producerId);
                    return 4;
                }
                out.println(formatTagFull(resolved.get()));
                return 0;
            }
        }
    }

    // -------------------------------------------------------------------------
    // helpers
    // -------------------------------------------------------------------------

    static byte[] parseHexHash(String hex) {
        if (hex == null) {
            throw new IllegalArgumentException("--hash must not be null");
        }
        String trimmed = hex.trim();
        if (trimmed.length() != EventHash.LENGTH * 2) {
            throw new IllegalArgumentException(
                    "--hash must be exactly "
                            + (EventHash.LENGTH * 2)
                            + " hex characters (got "
                            + trimmed.length()
                            + ")");
        }
        try {
            return HexFormat.of().parseHex(trimmed);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("--hash is not valid hex: " + e.getMessage());
        }
    }

    static Path siblingPublicKey(Path privateKeyFile) {
        return privateKeyFile.resolveSibling(privateKeyFile.getFileName().toString() + ".pub");
    }

    static KeyPair loadKeyPair(Path privateKey, Path publicKey, char[] passphrase)
            throws IOException {
        KeyManager km = new KeyManager();
        PrivateKey priv = km.loadPrivateKey(privateKey, passphrase);
        PublicKey pub = km.loadPublicKey(publicKey);
        return new KeyPair(pub, priv);
    }

    static String formatTagCreated(CarveTag tag) {
        return "created tag '"
                + tag.name()
                + "' → "
                + tag.targetChain()
                + "@"
                + tag.targetHash().toHex();
    }

    static String formatTagRow(CarveTag tag) {
        return tag.name() + "\t" + tag.targetChain() + "\t" + tag.targetHash().toHex();
    }

    static String formatTagFull(CarveTag tag) {
        StringBuilder sb = new StringBuilder();
        sb.append("name:         ").append(tag.name()).append('\n');
        sb.append("target_chain: ").append(tag.targetChain()).append('\n');
        sb.append("target_hash:  ").append(tag.targetHash().toHex()).append('\n');
        sb.append("signed_by:    ").append(HexFormat.of().formatHex(tag.signedBy())).append('\n');
        if (!tag.note().isEmpty()) {
            sb.append("note:         ").append(tag.note());
        }
        return sb.toString();
    }
}
