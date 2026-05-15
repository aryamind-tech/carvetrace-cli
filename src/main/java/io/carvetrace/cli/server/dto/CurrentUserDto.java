/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.dto;

import java.util.List;

/**
 * Auth-introspection payload returned by {@code GET /api/v1/auth/me}.
 * The frontend reads {@link #permittedOperations()} to decide which
 * action buttons to render.
 */
public record CurrentUserDto(
        String username,
        String role,
        List<String> groups,
        List<String> permittedOperations) {}
