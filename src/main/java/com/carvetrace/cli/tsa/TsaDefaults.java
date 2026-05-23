/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.tsa;

import java.util.List;

/**
 * Default RFC 3161 TSA providers used by the {@code report} command when the operator passes no
 * {@code --tsa-provider-url} override. Centralised here so the same list is surfaced via {@code
 * /api/v1/settings} (and consumed by the dashboard Anchoring page) without duplicating the URLs
 * across the codebase.
 *
 * <p>The two providers are queried in order with failover : the first to return a valid timestamp
 * wins ; the second is the fallback if the first is unreachable or rejects the request.
 */
public final class TsaDefaults {

    private TsaDefaults() {}

    public record Provider(String name, String url) {}

    public static final List<Provider> PROVIDERS =
            List.of(
                    new Provider("DigiCert", "http://timestamp.digicert.com"),
                    new Provider("Sectigo", "http://timestamp.sectigo.com"));
}
