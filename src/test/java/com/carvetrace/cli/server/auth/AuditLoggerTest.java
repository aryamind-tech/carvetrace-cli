/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.auth;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.mock.web.MockHttpServletRequest;

class AuditLoggerTest {

    private ListAppender<ILoggingEvent> appender;
    private ch.qos.logback.classic.Logger auditLog;

    @BeforeEach
    void setUp() {
        LoggerContext ctx = (LoggerContext) LoggerFactory.getILoggerFactory();
        auditLog = ctx.getLogger("AUDIT");
        appender = new ListAppender<>();
        appender.setContext(ctx);
        appender.start();
        auditLog.addAppender(appender);
        auditLog.setLevel(Level.DEBUG);
    }

    @AfterEach
    void tearDown() {
        auditLog.detachAppender(appender);
    }

    @Test
    void access_log_entry_is_single_line_json_with_expected_fields() {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/events");
        req.setRemoteAddr("10.0.0.5");

        new AuditLogger().logAccess("alice@example.com", Role.VIEWER, req);

        assertThat(appender.list).hasSize(1);
        String msg = appender.list.get(0).getFormattedMessage();
        assertThat(msg)
                .contains("\"user\":\"alice@example.com\"")
                .contains("\"role\":\"VIEWER\"")
                .contains("\"method\":\"GET\"")
                .contains("\"uri\":\"/api/v1/events\"")
                .contains("\"ip\":\"10.0.0.5\"")
                .contains("\"outcome\":\"ACCESS_GRANTED\"");
    }

    @Test
    void denial_log_entry_includes_required_role_when_present() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/v1/reconcile");
        req.setRemoteAddr("10.0.0.5");

        new AuditLogger().logDenial("bob@example.com", Role.VIEWER, req, Role.OPERATOR);

        String msg = appender.list.get(0).getFormattedMessage();
        assertThat(appender.list.get(0).getLevel()).isEqualTo(Level.WARN);
        assertThat(msg).contains("\"outcome\":\"ACCESS_DENIED:OPERATOR\"");
    }

    @Test
    void operation_log_entry_captures_operation_resource_and_outcome() {
        new AuditLogger()
                .logOperation(
                        "carol@example.com",
                        Role.OPERATOR,
                        "RECONCILE_SUBMITTED",
                        "job-abc-123",
                        "SUCCESS");

        String msg = appender.list.get(0).getFormattedMessage();
        assertThat(msg)
                .contains("\"user\":\"carol@example.com\"")
                .contains("\"role\":\"OPERATOR\"")
                .contains("\"method\":\"OPERATION\"")
                .contains("\"uri\":\"RECONCILE_SUBMITTED:job-abc-123\"")
                .contains("\"outcome\":\"SUCCESS\"");
    }

    @Test
    void x_forwarded_for_takes_precedence_over_remote_addr() {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/events");
        req.setRemoteAddr("10.0.0.5");
        req.addHeader("X-Forwarded-For", "198.51.100.7, 10.0.0.1, 10.0.0.5");

        new AuditLogger().logAccess("alice@example.com", Role.VIEWER, req);

        // We pick the LEFTMOST hop — that's the original client.
        assertThat(appender.list.get(0).getFormattedMessage()).contains("\"ip\":\"198.51.100.7\"");
    }
}
