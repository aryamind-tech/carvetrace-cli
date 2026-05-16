/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile.render;

import com.carvetrace.cli.reconcile.ReconcileReport;
import java.io.IOException;
import java.io.OutputStream;

/** Render a {@link ReconcileReport} to an output stream in a configured format. */
public interface ReportRenderer {
    void render(ReconcileReport report, OutputStream out) throws IOException;
}
