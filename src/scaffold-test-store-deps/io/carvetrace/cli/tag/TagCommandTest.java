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

import static org.assertj.core.api.Assertions.assertThat;

import com.carvetrace.cli.CarvetraceCli;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.store.crypto.KeyManager;
import com.carvetrace.store.producer.ProducerContext;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Path;
import java.security.KeyPair;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/**
 * End-to-end CLI tests for {@code carvetrace tag} (T17, prompt 04.02).
 *
 * <p>The fixture creates a real ProducerContext on disk, writes an event, closes the context, and
 * then exercises the tag subcommand via {@link CarvetraceCli#buildCommandLine()} — same path a user would
 * hit on the shell. Each test re-invokes the CLI so RocksDB locks never overlap.
 */
class TagCommandTest {

    private static final String PRODUCER = "compliance";
    private static final char[] PASSPHRASE = "test-passphrase".toCharArray();

    @TempDir Path tmp;

    private Path dataDir;
    private Path keyFile;
    private Path keyPubFile;
    private String targetHashHex;

    @BeforeEach
    void setup() throws IOException {
        dataDir = tmp.resolve("data");
        keyFile = tmp.resolve("compliance.key");
        keyPubFile = tmp.resolve("compliance.key.pub");

        KeyManager km = new KeyManager();
        KeyPair kp = km.generateKeyPair();
        km.savePrivateKey(keyFile, kp.getPrivate(), PASSPHRASE);
        km.savePublicKey(keyPubFile, kp.getPublic());

        // Write one event so we have something tag-able.
        try (ProducerContext producer =
                ProducerContext.open(
                        dataDir,
                        PRODUCER,
                        TagCommand.DEFAULT_SHARD,
                        TagCommand.DEFAULT_SEGMENT_SIZE,
                        kp)) {
            CarveEvent target = producer.writeEvent("year-end snapshot".getBytes());
            targetHashHex = target.hash().toHex();
        }
    }

    @Test
    @DisplayName("tag create + tag show + tag list — happy path round-trip")
    void createShowListRoundTrip() {
        // create
        ExecResult create =
                runCli(
                        "tag",
                        "create",
                        "--name=year-end-2025",
                        "--chain=" + PRODUCER,
                        "--hash=" + targetHashHex,
                        "--note=fiscal year-end snapshot",
                        "--sign-with=" + keyFile,
                        "--public-key=" + keyPubFile,
                        "--key-passphrase=" + new String(PASSPHRASE),
                        "--producer=" + PRODUCER,
                        "--data-dir=" + dataDir);
        assertThat(create.exitCode).as("create stderr: %s", create.err).isZero();
        assertThat(create.out).contains("created tag 'year-end-2025'");
        assertThat(create.out).contains(targetHashHex);

        // show
        ExecResult show =
                runCli(
                        "tag",
                        "show",
                        "--name=year-end-2025",
                        "--producer=" + PRODUCER,
                        "--data-dir=" + dataDir);
        assertThat(show.exitCode).as("show stderr: %s", show.err).isZero();
        assertThat(show.out).contains("name:         year-end-2025");
        assertThat(show.out).contains("target_chain: " + PRODUCER);
        assertThat(show.out).contains("target_hash:  " + targetHashHex);
        assertThat(show.out).contains("note:         fiscal year-end snapshot");

        // list
        ExecResult list = runCli("tag", "list", "--producer=" + PRODUCER, "--data-dir=" + dataDir);
        assertThat(list.exitCode).as("list stderr: %s", list.err).isZero();
        assertThat(list.out).contains("year-end-2025");
        assertThat(list.out).contains(PRODUCER);
        assertThat(list.out).contains(targetHashHex);
    }

    @Test
    @DisplayName("tag list against an empty tags chain prints '(no tags)'")
    void listEmpty() {
        ExecResult list = runCli("tag", "list", "--producer=" + PRODUCER, "--data-dir=" + dataDir);
        assertThat(list.exitCode).isZero();
        assertThat(list.out.trim()).isEqualTo("(no tags)");
    }

    @Test
    @DisplayName("tag show on an unknown tag exits non-zero with a clear error")
    void showMissingTag() {
        ExecResult show =
                runCli(
                        "tag",
                        "show",
                        "--name=does-not-exist",
                        "--producer=" + PRODUCER,
                        "--data-dir=" + dataDir);
        assertThat(show.exitCode).isNotZero();
        assertThat(show.err).contains("does-not-exist");
    }

    @Test
    @DisplayName("tag create rejects duplicate name with non-zero exit")
    void duplicateNameRejected() {
        // First create — succeeds.
        ExecResult first =
                runCli(
                        "tag",
                        "create",
                        "--name=year-end-2025",
                        "--chain=" + PRODUCER,
                        "--hash=" + targetHashHex,
                        "--sign-with=" + keyFile,
                        "--public-key=" + keyPubFile,
                        "--key-passphrase=" + new String(PASSPHRASE),
                        "--producer=" + PRODUCER,
                        "--data-dir=" + dataDir);
        assertThat(first.exitCode).isZero();

        // Second create with same name — must fail.
        ExecResult second =
                runCli(
                        "tag",
                        "create",
                        "--name=year-end-2025",
                        "--chain=" + PRODUCER,
                        "--hash=" + targetHashHex,
                        "--sign-with=" + keyFile,
                        "--public-key=" + keyPubFile,
                        "--key-passphrase=" + new String(PASSPHRASE),
                        "--producer=" + PRODUCER,
                        "--data-dir=" + dataDir);
        assertThat(second.exitCode).isNotZero();
        assertThat(second.err).contains("already exists");

        // List confirms only one tag landed.
        ExecResult list = runCli("tag", "list", "--producer=" + PRODUCER, "--data-dir=" + dataDir);
        long lines = list.out.lines().filter(l -> !l.isBlank()).count();
        assertThat(lines).as("exactly one tag entry: %s", list.out).isEqualTo(1);
    }

    @Test
    @DisplayName("tag create rejects invalid name characters with non-zero exit")
    void invalidNameRejected() {
        ExecResult bad =
                runCli(
                        "tag",
                        "create",
                        "--name=year end 2025",
                        "--chain=" + PRODUCER,
                        "--hash=" + targetHashHex,
                        "--sign-with=" + keyFile,
                        "--public-key=" + keyPubFile,
                        "--key-passphrase=" + new String(PASSPHRASE),
                        "--producer=" + PRODUCER,
                        "--data-dir=" + dataDir);
        assertThat(bad.exitCode).isNotZero();
        assertThat(bad.err).contains("year end 2025");
    }

    @Test
    @DisplayName("tag create with malformed --hash exits non-zero")
    void malformedHashRejected() {
        ExecResult bad =
                runCli(
                        "tag",
                        "create",
                        "--name=year-end-2025",
                        "--chain=" + PRODUCER,
                        "--hash=not-hex",
                        "--sign-with=" + keyFile,
                        "--public-key=" + keyPubFile,
                        "--key-passphrase=" + new String(PASSPHRASE),
                        "--producer=" + PRODUCER,
                        "--data-dir=" + dataDir);
        assertThat(bad.exitCode).isNotZero();
        assertThat(bad.err).containsAnyOf("--hash", "hex");
    }

    @Test
    @DisplayName("tag --help and tag (no args) print usage")
    void helpScreens() {
        assertThat(runCli("tag", "--help").exitCode).isZero();
        assertThat(runCli("tag").exitCode).isZero();
        assertThat(runCli("tag", "--help").out).contains("Create, list, and inspect");
    }

    // -------------------------------------------------------------------------

    private record ExecResult(int exitCode, String out, String err) {}

    private static ExecResult runCli(String... args) {
        StringWriter outBuf = new StringWriter();
        StringWriter errBuf = new StringWriter();
        CommandLine cmd = CarvetraceCli.buildCommandLine();
        cmd.setOut(new PrintWriter(outBuf));
        cmd.setErr(new PrintWriter(errBuf));
        int code = cmd.execute(args);
        return new ExecResult(code, outBuf.toString(), errBuf.toString());
    }
}
