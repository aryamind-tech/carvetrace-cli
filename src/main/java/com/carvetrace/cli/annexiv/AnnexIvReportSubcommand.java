/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.annexiv;

/**
 * v0.3 alias for {@link AiDecisionAuditReportSubcommand}. Note that the ServiceLoader entry in
 * {@code META-INF/services/com.carvetrace.cli.spi.CarveSubcommand} was migrated to the new class
 * name in Phase 2 ; an external integrator who still references the old class name in THEIR
 * ServiceLoader file would land on this deprecated subclass, which behaves identically.
 *
 * @deprecated since v0.4 ; use {@link AiDecisionAuditReportSubcommand} instead. Will be removed in
 *     v0.5.
 */
@Deprecated(since = "0.4.0", forRemoval = true)
public class AnnexIvReportSubcommand extends AiDecisionAuditReportSubcommand {
    public AnnexIvReportSubcommand() {
        super();
    }
}
