/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.outbox;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * v0.2.11 — CLI-local canonical preimage + HMAC-SHA256 helper for {@code carvetrace outbox
 * rotate-mac}. Mirrors the canonical layout documented in
 * {@code docs/outbox-integrity-guide.md} and implemented by
 * {@code com.carvetrace.sdk.pro.spring.outbox.integrity.OutboxIntegrityCalculator} :
 *
 * <pre>
 * "carvetrace_outbox_v1\n"
 *   || u64_be(id)
 *   || u64_be(createdAt_millis)
 *   || u32_be(payload.length) || payload
 *   || u32_be(eventType_utf8.length) || eventType_utf8
 *   || u32_be(producerId_utf8.length) || producerId_utf8
 * </pre>
 *
 * <p>The CLI ships this duplicate (instead of importing the starter) to keep the CLI's
 * dependency surface light — the starter pulls JPA + Spring AOP transitively.
 */
public final class OutboxMacPreimage {

    private static final byte[] PREFIX = "carvetrace_outbox_v1\n".getBytes(StandardCharsets.UTF_8);
    public static final int MAC_LENGTH = 32;

    private OutboxMacPreimage() {}

    public static byte[] hmac(byte[] secret, byte[] preimage) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            return mac.doFinal(preimage);
        } catch (Exception e) {
            throw new IllegalStateException("HMAC-SHA256 init failed: " + e.getMessage(), e);
        }
    }

    public static byte[] preimage(
            long id, long createdAtMillis, byte[] payload, String eventType, String producerId) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            out.write(PREFIX);
            out.write(longBe(id));
            out.write(longBe(createdAtMillis));
            byte[] p = payload == null ? new byte[0] : payload;
            out.write(intBe(p.length));
            out.write(p);
            byte[] et =
                    eventType == null
                            ? new byte[0]
                            : eventType.getBytes(StandardCharsets.UTF_8);
            out.write(intBe(et.length));
            out.write(et);
            byte[] pid =
                    producerId == null
                            ? new byte[0]
                            : producerId.getBytes(StandardCharsets.UTF_8);
            out.write(intBe(pid.length));
            out.write(pid);
            return out.toByteArray();
        } catch (Exception e) {
            throw new IllegalStateException("preimage build failed: " + e.getMessage(), e);
        }
    }

    private static byte[] longBe(long v) {
        return ByteBuffer.allocate(8).putLong(v).array();
    }

    private static byte[] intBe(int v) {
        return ByteBuffer.allocate(4).putInt(v).array();
    }
}
