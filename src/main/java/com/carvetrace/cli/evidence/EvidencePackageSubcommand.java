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
package com.carvetrace.cli.evidence;

import com.carvetrace.cli.spi.CarveSubcommand;

/**
 * ServiceLoader entry point for the {@code evidence-package} subcommand (D53.5 / prompt 09.17).
 * Registered in {@code META-INF/services/com.carvetrace.cli.spi.CarveSubcommand}.
 */
public final class EvidencePackageSubcommand implements CarveSubcommand {

    @Override
    public Object command() {
        return new EvidencePackageCommand();
    }
}
