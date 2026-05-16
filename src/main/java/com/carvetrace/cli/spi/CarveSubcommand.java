/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 *
 * This file is part of Carvetrace commercial software.
 * Use is governed by the proprietary license at the repository root
 * (see LICENSE file). Commercial license terms apply.
 *
 * Unauthorized copying, distribution, modification, or use of this
 * file, via any medium, is strictly prohibited.
 */
package com.carvetrace.cli.spi;

/**
 * Pluggable subcommand discovered at runtime via {@link java.util.ServiceLoader}.
 *
 * <p>Implementations register their FQCN in {@code
 * META-INF/services/com.carvetrace.cli.spi.CarveSubcommand}. {@link #command()} returns a picocli
 * {@code @Command}-annotated object that the root {@code carvetrace} CLI attaches via {@code
 * CommandLine#addSubcommand(Object)}.
 */
public interface CarveSubcommand {
    Object command();
}
