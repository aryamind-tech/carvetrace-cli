/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.auth;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import org.springframework.security.test.context.support.WithSecurityContext;

/**
 * Test annotation that injects an Authentication carrying NO {@code ROLE_*}
 * authorities — mirrors the runtime state established by
 * {@link AuthHeaderFilter} for authenticated users whose groups don't map to
 * any CarveTrace role.
 *
 * <p>Used by {@code EndpointAuthorizationTest} to verify the contract :
 * authenticated-but-unmapped → 403 (not 401).
 */
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.METHOD, ElementType.TYPE})
@WithSecurityContext(factory = WithNoneRoleSecurityContextFactory.class)
public @interface WithNoneRole {
    String username() default "unmapped@example.com";
}
