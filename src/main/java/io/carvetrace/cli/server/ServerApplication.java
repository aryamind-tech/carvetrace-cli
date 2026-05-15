/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server;

import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Spring Boot entry point for the embedded server. Component-scans only the
 * {@code io.carvetrace.cli.server} package — Spring stays invisible to every
 * other CLI subcommand.
 *
 * <p>Bootstrapped programmatically from {@link
 * io.carvetrace.cli.server.cmd.ServeCommand}, not from a {@code main} method,
 * so the existing picocli entry point in {@code CarveTraceCli} remains the
 * single process entry. {@code carvetrace serve} resolves the subcommand,
 * picocli calls {@link io.carvetrace.cli.server.cmd.ServeCommand#call}, that
 * method instantiates {@link org.springframework.boot.SpringApplication}, sets
 * the {@code carvetrace.*} properties from CLI flags, and runs.
 */
@SpringBootApplication(scanBasePackages = "io.carvetrace.cli.server")
public class ServerApplication {
    // Marker class. No main() — see ServeCommand.
}
