/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.bundle;

import com.carvetrace.cli.server.persistence.EnvelopeLogReader;
import com.carvetrace.cli.server.persistence.TsaAnchorFileReader;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.sdk.adapter.rocksdb.CarveEventEnvelopeCodec;
import com.carvetrace.sdk.report.decoder.PrivacyMode;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Objects;

/**
 * CARVETRACE.V04.BUNDLE_EXPORT Phase 4a — exports raw signed events + TSA anchors for the bundle's
 * {@code raw/} directory.
 *
 * <p><b>Q3 contract — internal mode only</b> : this exporter REFUSES anything other than {@link
 * PrivacyMode#INTERNAL}. Re-pseudonymizing event payload bytes would change the bytes over which
 * the {@code producer_signature} was computed at write time, invalidating the ECDSA signature ; the
 * chain hash chain also breaks because downstream events' {@code parent_hash} fields reference
 * hashes computed from the un-pseudonymized event bytes. The SpotlightProof- style wrapper that
 * would solve this (re-sign each event with a wrapper proto referencing the original hash, signed
 * at bundle-time) is tracked as TD-012 for v0.5.
 *
 * <p>Callers that want a non-internal privacy mode for the bundle should be redirected at the CLI /
 * service layer (return exit 2 with the message defined in {@link #PRIVACY_REFUSAL_MESSAGE}). This
 * class throws {@link IllegalStateException} if invoked with a non-internal mode — the CLI must
 * catch upstream.
 */
public final class RawEventsExporter {

    public static final String PRIVACY_REFUSAL_MESSAGE =
            "ERROR: --format bundle includes raw signed events which can only be exported in"
                    + " internal privacy mode in v0.4.\n"
                    + "\n"
                    + "Technical reason : each event on the chain carries an ECDSA-P256 signature\n"
                    + "computed over the canonical event bytes including the payload at write time.\n"
                    + "Re-pseudonymizing the payload changes those bytes, invalidating the signature ;\n"
                    + "the chain hash chain (downstream events' parent_hash) also breaks because the\n"
                    + "hashes depend on the original event bytes. The SpotlightProof-style wrapper\n"
                    + "that would solve this (re-sign each event with a wrapper proto referencing\n"
                    + "the original chain hash) is planned for v0.5 (TD-012).\n"
                    + "\n"
                    + "You requested --privacy-mode %s.\n"
                    + "\n"
                    + "Options :\n"
                    + "  - Omit --privacy-mode (defaults to internal) if this bundle stays inside\n"
                    + "    your organization.\n"
                    + "  - For external sharing, export individual reports in auditor mode\n"
                    + "    (--format pdf --privacy-mode auditor) instead of a full bundle ; the rich\n"
                    + "    rendered reports DO support auditor/regulator/public privacy modes today.\n"
                    + "    Only the raw signed events inside a bundle are restricted to internal.\n";

    private RawEventsExporter() {}

    /**
     * Read the envelope log + anchors directory and return a serialized export bundle.
     *
     * @throws IllegalStateException if {@code mode} is not {@link PrivacyMode#INTERNAL}
     */
    public static RawEventsExport export(
            Path carveDataDir, long fromHlc, long toHlc, PrivacyMode mode) throws IOException {
        Objects.requireNonNull(carveDataDir, "carveDataDir");
        Objects.requireNonNull(mode, "mode");
        if (mode != PrivacyMode.INTERNAL) {
            throw new IllegalStateException(
                    String.format(
                            PRIVACY_REFUSAL_MESSAGE,
                            mode.name().toLowerCase(java.util.Locale.ROOT)));
        }

        // 1. Raw envelopes — re-encode via the original RocksDB codec so we ship the
        //    chain-canonical bytes (parent_hash linkage + producer_signature intact).
        ByteArrayOutputStream eventsBuf = new ByteArrayOutputStream(64 * 1024);
        int eventCount = 0;
        try (EnvelopeLogReader reader = new EnvelopeLogReader(carveDataDir)) {
            for (Iterator<CarveEvent> it = reader.iterator(); it.hasNext(); ) {
                CarveEvent ev = it.next();
                if (ev.hlc() < fromHlc || ev.hlc() > toHlc) continue;
                byte[] encoded = CarveEventEnvelopeCodec.encode(ev);
                writeLengthPrefixed(eventsBuf, encoded);
                eventCount++;
            }
        } catch (IOException ioe) {
            // empty envelope log — surfaced as zero events, not a hard error
            if (ioe.getMessage() == null || !ioe.getMessage().contains("no envelope log")) {
                throw ioe;
            }
        }

        // 2. TSA anchors covering the period — filter the dataDir/anchors/ store.
        Path anchorsDir = carveDataDir.resolve("anchors");
        List<TsaAnchor> allAnchors = TsaAnchorFileReader.readAll(anchorsDir);
        List<TsaAnchor> covering = new ArrayList<>();
        for (TsaAnchor a : allAnchors) {
            // Implicit-full-coverage convention : (covers_chain_seq_from == 0 && to == 0) means
            // "covers the whole chain known at anchor time". We include such anchors
            // unconditionally.
            boolean implicit = a.getCoversChainSeqFrom() == 0L && a.getCoversChainSeqTo() == 0L;
            if (implicit) {
                covering.add(a);
                continue;
            }
            // Otherwise the anchor declares an explicit chain_seq range. We have no chain_seq
            // here (HLC-indexed exporter) so we accept all anchors whose anchor_time_hlc falls
            // in the report period — operator-grade approximation, matches the rendered report's
            // own TsaCoverage compute boundary.
            if (a.getAnchorTimeHlc() >= fromHlc && a.getAnchorTimeHlc() <= toHlc) {
                covering.add(a);
            }
        }
        ByteArrayOutputStream anchorsBuf = new ByteArrayOutputStream(4 * 1024);
        for (TsaAnchor a : covering) {
            writeLengthPrefixed(anchorsBuf, a.toByteArray());
        }

        return new RawEventsExport(
                eventsBuf.toByteArray(), anchorsBuf.toByteArray(), eventCount, covering.size());
    }

    /**
     * Length-prefixed framing : 4-byte big-endian length followed by the message bytes. Lets the
     * verifier read back the concatenated stream into a list of messages without needing a
     * `repeated` wrapper proto. Cheap and self-describing.
     */
    private static void writeLengthPrefixed(ByteArrayOutputStream out, byte[] bytes)
            throws IOException {
        int len = bytes.length;
        out.write((len >>> 24) & 0xff);
        out.write((len >>> 16) & 0xff);
        out.write((len >>> 8) & 0xff);
        out.write(len & 0xff);
        out.write(bytes);
    }

    /** Bundle of raw byte payloads + counts. {@link BundleBuilder} writes each to the ZIP. */
    public record RawEventsExport(
            byte[] eventsProtoBytes,
            byte[] tsaAnchorsProtoBytes,
            int eventCount,
            int anchorCount) {}
}
