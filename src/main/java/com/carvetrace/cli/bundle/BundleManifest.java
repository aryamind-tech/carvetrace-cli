/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.bundle;

import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.StringWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.TreeMap;

/**
 * CARVETRACE.V04.BUNDLE_EXPORT Phase 4a — bundle manifest data + canonical JSON serialization.
 *
 * <p><b>Q8 canonical form</b> (operator decision : write-order JSON via sorted keys, NOT full RFC
 * 8785 JCS). Implementation choices that make the byte output deterministic across machines :
 *
 * <ul>
 *   <li>Sorted keys — iterated via {@link TreeMap}.
 *   <li>UTF-8 with no BOM.
 *   <li>2-space indent, LF line endings (no CRLF, no trailing newline).
 *   <li>Numbers serialized via {@link Long#toString} / {@link Integer#toString} — no scientific
 *       notation, no float formatting (bundle manifest has no float fields).
 *   <li>Strings ASCII-only escape — non-ASCII characters get {@code \\uXXXX} so the byte output is
 *       independent of the JVM's default {@code String} encoding behaviour.
 * </ul>
 *
 * <p>{@link com.carvetrace.cli.bundle.BundleManifestReproducibilityTest} guards this : two separate
 * {@code toCanonicalBytes()} calls with the same inputs produce byte-identical output. If a future
 * refactor breaks this, the bundle signature stops verifying for already-shipped bundles — the test
 * is the early-warning.
 *
 * <p>This module does NOT depend on Jackson — bringing in a JSON library just for serialization
 * would expand the carvetrace-cli runtime footprint. The hand-written writer here is small,
 * deterministic, and avoids configuration-quirk surprises (Jackson's sorting / escaping behaviour
 * varies across versions).
 */
public final class BundleManifest {

    public static final String BUNDLE_VERSION = "1.0";

    private final String carvetraceVersion;
    private final String bundleId;
    private final String generatedAtUtc;
    private final long generatedAtHlc;
    private final ProducerInfo producer;
    private final Period period;
    private final String privacyMode;
    private final int sampleSize;
    private final String samplingStrategy;
    private final List<FileEntry> files;
    private final List<String> frameworkMappingsPresent;
    private final VerificationInstructions verificationInstructions;

    private BundleManifest(Builder b) {
        this.carvetraceVersion = b.carvetraceVersion;
        this.bundleId = b.bundleId;
        this.generatedAtUtc = b.generatedAtUtc;
        this.generatedAtHlc = b.generatedAtHlc;
        this.producer = b.producer;
        this.period = b.period;
        this.privacyMode = b.privacyMode;
        this.sampleSize = b.sampleSize;
        this.samplingStrategy = b.samplingStrategy;
        this.files = List.copyOf(b.files);
        this.frameworkMappingsPresent = List.copyOf(b.frameworkMappingsPresent);
        this.verificationInstructions = b.verificationInstructions;
    }

    public List<FileEntry> files() {
        return files;
    }

    public byte[] toCanonicalBytes() {
        StringWriter sw = new StringWriter(2048);
        try {
            writeTo(sw);
        } catch (IOException e) {
            throw new IllegalStateException("StringWriter doesn't throw", e);
        }
        return sw.toString().getBytes(StandardCharsets.UTF_8);
    }

    public void writeTo(Writer w) throws IOException {
        JsonWriter j = new JsonWriter(w, 0);
        TreeMap<String, Object> root = new TreeMap<>();
        root.put("bundle_version", BUNDLE_VERSION);
        root.put("bundle_id", bundleId);
        root.put("carvetrace_version", carvetraceVersion);
        root.put("generated_at_hlc", generatedAtHlc);
        root.put("generated_at_utc", generatedAtUtc);
        root.put("privacy_mode", privacyMode);
        root.put("sample_size", (long) sampleSize);
        root.put("sampling_strategy", samplingStrategy);

        TreeMap<String, Object> producerJson = new TreeMap<>();
        producerJson.put("display_name", producer.displayName());
        producerJson.put("fingerprint", "sha256:" + producer.fingerprintHex());
        producerJson.put("id", producer.id());
        root.put("producer", producerJson);

        TreeMap<String, Object> periodJson = new TreeMap<>();
        periodJson.put("from_utc", period.fromUtc());
        periodJson.put("to_utc", period.toUtc());
        root.put("period", periodJson);

        List<Object> filesJson = new ArrayList<>();
        for (FileEntry fe : files) {
            TreeMap<String, Object> fj = new TreeMap<>();
            fj.put("path", fe.path());
            fj.put("sha256", "sha256:" + fe.sha256Hex());
            fj.put("size_bytes", fe.sizeBytes());
            filesJson.add(fj);
        }
        root.put("files", filesJson);

        root.put("framework_mappings_present", new ArrayList<>(frameworkMappingsPresent));

        TreeMap<String, Object> vi = new TreeMap<>();
        vi.put("verifier_maven_coordinates", verificationInstructions.mavenCoordinates());
        vi.put("verifier_github_source", verificationInstructions.githubSource());
        vi.put("verifier_download_url", verificationInstructions.verifierDownloadUrl());
        root.put("verification_instructions", vi);

        j.writeValue(root);
    }

    /** UTF-8 canonical-bytes shortcut — useful for the signer. */
    public static byte[] canonicalBytes(BundleManifest manifest) {
        return manifest.toCanonicalBytes();
    }

    // ------------------------------------------------------------------
    // Nested value types
    // ------------------------------------------------------------------

    public record ProducerInfo(String id, String displayName, String fingerprintHex) {}

    public record Period(String fromUtc, String toUtc) {}

    public record FileEntry(String path, long sizeBytes, String sha256Hex) {}

    public record VerificationInstructions(
            String mavenCoordinates, String githubSource, String verifierDownloadUrl) {}

    // ------------------------------------------------------------------
    // Builder
    // ------------------------------------------------------------------

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private String carvetraceVersion = "0.4.0";
        private String bundleId;
        private String generatedAtUtc;
        private long generatedAtHlc;
        private ProducerInfo producer;
        private Period period;
        private String privacyMode = "internal";
        private int sampleSize = 20;
        private String samplingStrategy = "most_recent";
        private final List<FileEntry> files = new ArrayList<>();
        private final List<String> frameworkMappingsPresent = new ArrayList<>();
        private VerificationInstructions verificationInstructions;

        public Builder carvetraceVersion(String v) {
            this.carvetraceVersion = Objects.requireNonNull(v);
            return this;
        }

        public Builder bundleId(String id) {
            this.bundleId = Objects.requireNonNull(id);
            return this;
        }

        public Builder generatedAt(String utc, long hlc) {
            this.generatedAtUtc = Objects.requireNonNull(utc);
            this.generatedAtHlc = hlc;
            return this;
        }

        public Builder producer(ProducerInfo p) {
            this.producer = Objects.requireNonNull(p);
            return this;
        }

        public Builder period(Period p) {
            this.period = Objects.requireNonNull(p);
            return this;
        }

        public Builder privacyMode(String m) {
            this.privacyMode = Objects.requireNonNull(m);
            return this;
        }

        public Builder sampleSize(int n) {
            this.sampleSize = n;
            return this;
        }

        public Builder samplingStrategy(String s) {
            this.samplingStrategy = Objects.requireNonNull(s);
            return this;
        }

        public Builder addFile(FileEntry e) {
            files.add(Objects.requireNonNull(e));
            return this;
        }

        public Builder addFrameworkMapping(String m) {
            frameworkMappingsPresent.add(Objects.requireNonNull(m));
            return this;
        }

        public Builder verificationInstructions(VerificationInstructions vi) {
            this.verificationInstructions = Objects.requireNonNull(vi);
            return this;
        }

        public BundleManifest build() {
            Objects.requireNonNull(bundleId, "bundleId");
            Objects.requireNonNull(generatedAtUtc, "generatedAtUtc");
            Objects.requireNonNull(producer, "producer");
            Objects.requireNonNull(period, "period");
            Objects.requireNonNull(verificationInstructions, "verificationInstructions");
            return new BundleManifest(this);
        }
    }

    // ------------------------------------------------------------------
    // Hand-rolled JSON writer — see class-level Q8 contract.
    // ------------------------------------------------------------------

    private static final class JsonWriter {
        private final Writer w;
        private int indent;

        JsonWriter(Writer w, int indent) {
            this.w = w;
            this.indent = indent;
        }

        @SuppressWarnings("unchecked")
        void writeValue(Object v) throws IOException {
            if (v == null) {
                w.write("null");
            } else if (v instanceof String s) {
                writeString(s);
            } else if (v instanceof Long l) {
                w.write(Long.toString(l));
            } else if (v instanceof Integer i) {
                w.write(Integer.toString(i));
            } else if (v instanceof Boolean b) {
                w.write(b ? "true" : "false");
            } else if (v instanceof TreeMap) {
                writeObject((TreeMap<String, Object>) v);
            } else if (v instanceof List) {
                writeArray((List<Object>) v);
            } else {
                throw new IllegalArgumentException("unsupported JSON type: " + v.getClass());
            }
        }

        private void writeObject(TreeMap<String, Object> m) throws IOException {
            if (m.isEmpty()) {
                w.write("{}");
                return;
            }
            w.write("{\n");
            indent++;
            int i = 0;
            for (var e : m.entrySet()) {
                writeIndent();
                writeString(e.getKey());
                w.write(": ");
                writeValue(e.getValue());
                if (i++ < m.size() - 1) w.write(",");
                w.write("\n");
            }
            indent--;
            writeIndent();
            w.write("}");
        }

        private void writeArray(List<Object> a) throws IOException {
            if (a.isEmpty()) {
                w.write("[]");
                return;
            }
            w.write("[\n");
            indent++;
            for (int i = 0; i < a.size(); i++) {
                writeIndent();
                writeValue(a.get(i));
                if (i < a.size() - 1) w.write(",");
                w.write("\n");
            }
            indent--;
            writeIndent();
            w.write("]");
        }

        private void writeIndent() throws IOException {
            for (int k = 0; k < indent; k++) w.write("  ");
        }

        private void writeString(String s) throws IOException {
            w.write('"');
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"' -> w.write("\\\"");
                    case '\\' -> w.write("\\\\");
                    case '\n' -> w.write("\\n");
                    case '\r' -> w.write("\\r");
                    case '\t' -> w.write("\\t");
                    case '\b' -> w.write("\\b");
                    case '\f' -> w.write("\\f");
                    default -> {
                        if (c < 0x20 || c > 0x7E) {
                            // ASCII-only escape so the byte output is
                            // independent of the JVM default charset.
                            w.write(String.format("\\u%04x", (int) c));
                        } else {
                            w.write(c);
                        }
                    }
                }
            }
            w.write('"');
        }
    }

    /** Convenience for {@link OutputStreamWriter}-based callers. Not currently used. */
    @SuppressWarnings("unused")
    private static Writer utf8Writer(java.io.OutputStream out) {
        return new OutputStreamWriter(out, StandardCharsets.UTF_8);
    }
}
