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
package com.carvetrace.cli.trust;

import com.carvetrace.cli.spi.CarveSubcommand;

/**
 * ServiceLoader entry point for the {@code trust} subcommand (D46.7, prompt 09.10). Registered in
 * {@code META-INF/services/com.carvetrace.cli.spi.CarveSubcommand}.
 */
public final class TrustSubcommand implements CarveSubcommand {

    @Override
    public Object command() {
        return new TrustCommand();
    }
}
