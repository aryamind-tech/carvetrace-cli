/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import io.carvetrace.cli.server.config.CarveTraceProperties;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.event.ApplicationStartedEvent;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * Verifies the v0.2.3 hard rule : public bind without RBAC must refuse
 * to start unless the operator passed the explicit opt-out flag.
 */
class StartupSecurityCheckTest {

    @Test
    void loopback_bind_does_not_attempt_to_exit_when_rbac_disabled() {
        runCheck(bind("127.0.0.1"), rbac(false), /* shouldExit = */ false);
    }

    @Test
    void public_bind_with_rbac_enabled_does_not_attempt_to_exit() {
        runCheck(bind("0.0.0.0"), rbac(true), /* shouldExit = */ false);
    }

    @Test
    void public_bind_with_accept_no_auth_opts_out_safely() {
        runCheck(bind("0.0.0.0", true), rbac(false), /* shouldExit = */ false);
    }

    @Test
    void public_bind_without_rbac_or_optout_attempts_exit() {
        runCheck(bind("0.0.0.0"), rbac(false), /* shouldExit = */ true);
    }

    @Test
    void ipv6_loopback_treated_as_loopback() {
        runCheck(bind("::1"), rbac(false), /* shouldExit = */ false);
    }

    @Test
    void exit_code_is_one_when_spring_application_returns_zero() {
        // SpringApplication.exit returns 0 (orderly) — our check forces 1 as
        // the JVM exit code so deployment scripts can distinguish.
        AtomicInteger captured = new AtomicInteger(-1);
        StartupSecurityCheck check = new StartupSecurityCheck(
                bind("0.0.0.0"), rbac(false));
        check.exitHandler = captured::set;

        ApplicationStartedEvent event = mock(ApplicationStartedEvent.class);
        ConfigurableApplicationContext ctx = mock(ConfigurableApplicationContext.class);
        org.mockito.Mockito.when(event.getApplicationContext()).thenReturn(ctx);

        try (MockedStatic<SpringApplication> spring = mockStatic(SpringApplication.class)) {
            spring.when(() -> SpringApplication.exit(any(), any())).thenReturn(0);
            check.onApplicationEvent(event);
        }
        assertThat(captured.get()).isEqualTo(1);
    }

    // ---- helpers ----

    private static CarveTraceProperties bind(String addr) {
        return bind(addr, false);
    }

    private static CarveTraceProperties bind(String addr, boolean acceptNoAuth) {
        CarveTraceProperties p = new CarveTraceProperties();
        p.setServerBind(addr);
        p.setAcceptNoAuth(acceptNoAuth);
        return p;
    }

    private static RbacProperties rbac(boolean enabled) {
        RbacProperties r = new RbacProperties();
        r.setEnabled(enabled);
        return r;
    }

    private static void runCheck(CarveTraceProperties props, RbacProperties rbac,
                                   boolean shouldExit) {
        ApplicationStartedEvent event = mock(ApplicationStartedEvent.class);
        ConfigurableApplicationContext ctx = mock(ConfigurableApplicationContext.class);
        org.mockito.Mockito.when(event.getApplicationContext()).thenReturn(ctx);

        AtomicInteger exitCalls = new AtomicInteger(0);
        StartupSecurityCheck check = new StartupSecurityCheck(props, rbac);
        check.exitHandler = code -> exitCalls.incrementAndGet();

        try (MockedStatic<SpringApplication> spring = mockStatic(SpringApplication.class)) {
            spring.when(() -> SpringApplication.exit(any(), any())).thenReturn(1);

            check.onApplicationEvent(event);

            if (shouldExit) {
                spring.verify(() -> SpringApplication.exit(any(), any()), times(1));
                assertThat(exitCalls.get()).isEqualTo(1);
            } else {
                spring.verify(() -> SpringApplication.exit(any(), any()), never());
                assertThat(exitCalls.get()).isZero();
            }
        }
    }
}
