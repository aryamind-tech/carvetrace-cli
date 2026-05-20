/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.annexiv;

/**
 * v0.3 alias for {@link AiDecisionAuditReportCommand}. Preserves picocli registration for any
 * external integrator who wired the old class as a subcommand of their own carvetrace harness.
 *
 * <p>Note : the picocli {@code @Command(name = "...")} attribute on the parent already accepts
 * the historical CLI verbs (Phase 3 work). This Java-class alias covers the SPI-import case
 * separately.
 *
 * @deprecated since v0.4 ; use {@link AiDecisionAuditReportCommand} instead. Will be removed
 *     in v0.5.
 */
@Deprecated(since = "0.4.0", forRemoval = true)
public class AnnexIvReportCommand extends AiDecisionAuditReportCommand {
    public AnnexIvReportCommand() {
        super();
    }
}
