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
package com.carvetrace.cli.rotate;

import com.carvetrace.cli.spi.CarveSubcommand;

/** ServiceLoader entry point for {@code carvetrace rotate-node-key} (D46.5, prompt 09.10). */
public final class RotateNodeKeySubcommand implements CarveSubcommand {

    @Override
    public Object command() {
        return new RotateNodeKeyCommand();
    }
}
