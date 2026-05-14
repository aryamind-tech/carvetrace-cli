/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.reconcile;

import java.io.PrintWriter;

/**
 * Scaffolding runner — wires the parsed {@link ReconcileOptions} to the comparison pipeline.
 *
 * <p>v0.1 step 1 ships the option-validation surface only ; subsequent steps add the CTP reader,
 * source adapters, comparison engine, and renderer.
 */
final class ReconcileRunner {

    private final ReconcileOptions options;
    private final PrintWriter out;
    private final PrintWriter err;

    ReconcileRunner(ReconcileOptions options, PrintWriter out, PrintWriter err) {
        this.options = options;
        this.out = out;
        this.err = err;
    }

    ReconcileResult run() {
        if (options.verbose()) {
            out.println("carvetrace reconcile");
            out.println("  ctp:           " + options.ctpFile());
            out.println("  source:        " + options.source());
            out.println("  source-type:   " + options.sourceType());
            options.table().ifPresent(t -> out.println("  table:         " + t));
            out.println("  tx-id-column:  " + options.txIdColumn());
            out.println("  compare cols:  " + options.compareColumns());
            if (options.hasPiiColumns()) {
                out.println("  pii cols:      " + options.piiColumns());
            }
            out.println("  time-tol:      " + options.timeTolerance());
            out.println("  format:        " + options.format());
        }
        // Step 1 scaffolding: pipeline not yet wired. Subsequent steps replace this stub.
        return new ReconcileResult.Passed();
    }
}
