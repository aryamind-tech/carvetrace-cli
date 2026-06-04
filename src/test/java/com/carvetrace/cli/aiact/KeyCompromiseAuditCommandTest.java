/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.chain.HashComputer;
import com.carvetrace.protocol.compromise.KeyCompromiseEventCodec;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.verify.chain.EnvelopeStreamCodec;
import com.carvetrace.verify.compromise.KeyCompromisedEventVerifier;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/**
 * CARVETRACE.FORGEABILITY Phase F2 — pins the equality contract : the new {@code carvetrace ai-act
 * key-compromise-audit} CLI verb produces the SAME verdict that {@link KeyCompromisedEventVerifier}
 * produces directly on the same chain. No re-derivation in the CLI layer ; the command is a thin
 * shim.
 */
class KeyCompromiseAuditCommandTest {

    private static byte[] fill32(byte b) {
        byte[] out = new byte[32];
        java.util.Arrays.fill(out, b);
        return out;
    }

    private static int run(Object cmd, StringWriter out, StringWriter err, String... args) {
        CommandLine c = new CommandLine(cmd);
        c.setOut(new PrintWriter(out));
        c.setErr(new PrintWriter(err));
        return c.execute(args);
    }

    private static CarveEvent buildEvent(
            EventHash parent, long hlc, byte[] schemaHash, byte[] producerKeyFp, byte[] payload) {
        EventHash hash =
                HashComputer.computeHash(
                        parent, hlc, schemaHash, producerKeyFp, payload, List.of());
        return new CarveEvent(
                hash,
                parent,
                hlc,
                schemaHash,
                producerKeyFp,
                payload,
                new byte[0],
                new ArrayList<>());
    }

    private static Path writeChain(Path dir, String name, List<CarveEvent> chain) throws Exception {
        Path p = dir.resolve(name);
        Files.write(p, EnvelopeStreamCodec.encodeAll(chain));
        return p;
    }

    @Test
    void honest_self_report_PASSES_via_CLI(@TempDir Path tmp) throws Exception {
        byte[] reporterFp = fill32((byte) 0x11);
        byte[] compromisedFp = fill32((byte) 0xAA);
        byte[] replacementFp = fill32((byte) 0xBB);
        byte[] payload =
                KeyCompromiseEventCodec.encode(
                        compromisedFp, 100L, 200L, reporterFp, replacementFp);
        CarveEvent e = buildEvent(EventHash.GENESIS, 0L, new byte[32], reporterFp, payload);
        Path chain = writeChain(tmp, "events.proto", List.of(e));

        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc = run(new KeyCompromiseAuditCommand(), out, err, "--events", chain.toString());
        assertEquals(0, rc, () -> out + " / " + err);
        assertTrue(out.toString().contains("verdict    = VERIFIED"));
        assertTrue(out.toString().contains("events checked = 1"));
    }

    @Test
    void impersonation_FAILS_via_CLI_with_legible_reason(@TempDir Path tmp) throws Exception {
        // THE F2 PROOF. Envelope signed by producer X (0x11) ; payload's reported_by names
        // producer Y (0x22). The protocol-documented invariant
        // (key_compromised_event.proto:56-60) is violated. Pre-F2 the CLI did not expose
        // this check ; post-F2 the verb rejects loudly.
        byte[] envelopeFp = fill32((byte) 0x11);
        byte[] forgedReporterFp = fill32((byte) 0x22);
        byte[] compromisedFp = fill32((byte) 0xAA);
        byte[] replacementFp = fill32((byte) 0xBB);
        byte[] payload =
                KeyCompromiseEventCodec.encode(
                        compromisedFp, 100L, 200L, forgedReporterFp, replacementFp);
        CarveEvent e = buildEvent(EventHash.GENESIS, 0L, new byte[32], envelopeFp, payload);
        Path chain = writeChain(tmp, "events.proto", List.of(e));

        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc = run(new KeyCompromiseAuditCommand(), out, err, "--events", chain.toString());
        assertNotEquals(0, rc, "impersonation MUST be rejected at the CLI surface");
        assertEquals(2, rc);
        assertTrue(
                out.toString().contains("FAILED") && out.toString().contains("impersonation"),
                "CLI output must surface the impersonation reason : " + out);
    }

    @Test
    void CLI_verdict_EQUALS_verifier_verdict_on_same_chain(@TempDir Path tmp) throws Exception {
        // F2 EQUALITY CONTRACT — chain with one honest self-report : both the engine
        // and the CLI must return Verified with eventsChecked=1.
        byte[] reporterFp = fill32((byte) 0x11);
        byte[] compromisedFp = fill32((byte) 0xAA);
        byte[] replacementFp = fill32((byte) 0xBB);
        byte[] payload =
                KeyCompromiseEventCodec.encode(
                        compromisedFp, 100L, 200L, reporterFp, replacementFp);
        CarveEvent e = buildEvent(EventHash.GENESIS, 0L, new byte[32], reporterFp, payload);
        List<CarveEvent> chain = List.of(e);
        Path chainFile = writeChain(tmp, "events.proto", chain);

        // Engine answer.
        KeyCompromisedEventVerifier.Result engineVerdict =
                KeyCompromisedEventVerifier.verify(chain.iterator());

        // CLI answer (json).
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc =
                run(
                        new KeyCompromiseAuditCommand(),
                        out,
                        err,
                        "--events",
                        chainFile.toString(),
                        "--format",
                        "json");
        assertEquals(engineVerdict.isVerified() ? 0 : 2, rc, "exit code must match engine");
        if (engineVerdict instanceof KeyCompromisedEventVerifier.Result.Verified v) {
            assertTrue(
                    out.toString().contains("\"eventsChecked\":" + v.eventsChecked()),
                    "CLI eventsChecked must equal engine value : " + out);
        }
    }
}
