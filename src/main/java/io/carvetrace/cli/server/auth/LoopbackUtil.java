/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.auth;

/**
 * Single source of truth for "is this address loopback ?".
 *
 * <p>v0.2.3 AUDIT.FIX E aligns {@link StartupSecurityCheck} and
 * {@link AuthHeaderFilter} on the same strict definition : only the
 * canonical loopback addresses are recognised. Other IPs in the
 * {@code 127.0.0.0/8} block (e.g. {@code 127.0.0.2}) are treated as
 * non-loopback, so neither the dev-bypass nor the startup-check
 * exemption applies to them. Stricter = safer.
 */
public final class LoopbackUtil {

    private LoopbackUtil() {}

    /** Canonical loopback addresses. */
    public static boolean isLoopback(String address) {
        if (address == null || address.isBlank()) return false;
        return address.equals("127.0.0.1")
                || address.equals("localhost")
                || address.equals("::1")
                || address.equals("0:0:0:0:0:0:0:1");
    }
}
