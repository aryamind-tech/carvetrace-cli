/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.auth;

/**
 * Three-tier role model for the embedded web UI (v0.2.3).
 *
 * <ul>
 *   <li>{@link #VIEWER} — read-only : browse events, view reports + anchors, verify uploaded files,
 *       view settings.
 *   <li>{@link #OPERATOR} — VIEWER plus generation : generate reports, generate spotlight proofs,
 *       run integrity checks.
 *   <li>{@link #ADMIN} — OPERATOR plus system operations : trigger manual TSA anchors, access the
 *       actuator endpoints.
 * </ul>
 *
 * <p>{@link #NONE} is the sentinel for "authenticated but no group matched any CarveTrace role" —
 * these requests are rejected with 403.
 */
public enum Role {
    NONE(0),
    VIEWER(1),
    OPERATOR(2),
    ADMIN(3);

    private final int level;

    Role(int level) {
        this.level = level;
    }

    /** True when this role's level is at least as high as {@code required}. */
    public boolean canExercise(Role required) {
        return this.level >= required.level;
    }

    /** Spring Security authority string : prefixed with the conventional {@code ROLE_}. */
    public String springAuthority() {
        return "ROLE_" + this.name();
    }

    public int level() {
        return level;
    }
}
