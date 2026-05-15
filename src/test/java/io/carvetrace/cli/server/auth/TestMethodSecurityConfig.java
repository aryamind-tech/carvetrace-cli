/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.auth;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;

/**
 * @WebMvcTest doesn't auto-configure {@code @EnableMethodSecurity} ; without
 * it, every {@code @PreAuthorize} annotation on the controllers is silently
 * ignored. Tests that want to exercise the role matrix {@code @Import} this
 * configuration to enable method security in the slice.
 */
@TestConfiguration
@EnableMethodSecurity(prePostEnabled = true)
public class TestMethodSecurityConfig {
}
