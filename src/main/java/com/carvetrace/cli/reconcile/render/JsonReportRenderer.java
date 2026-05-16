/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile.render;

import com.carvetrace.cli.reconcile.ReconcileReport;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import java.io.IOException;
import java.io.OutputStream;

/**
 * Renders a {@link ReconcileReport} as pretty-printed JSON. Uses Jackson's JSR-310 module so {@link
 * java.time.Instant} fields serialize as ISO-8601 strings.
 */
public final class JsonReportRenderer implements ReportRenderer {

    private final ObjectMapper mapper;

    public JsonReportRenderer() {
        this.mapper =
                new ObjectMapper()
                        .registerModule(new JavaTimeModule())
                        .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
                        .enable(SerializationFeature.INDENT_OUTPUT);
    }

    @Override
    public void render(ReconcileReport report, OutputStream out) throws IOException {
        mapper.writeValue(out, report);
    }
}
