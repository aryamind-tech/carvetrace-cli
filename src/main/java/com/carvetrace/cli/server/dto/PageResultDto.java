/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

import java.util.List;

/** Cursor-paginated result envelope. */
public record PageResultDto<T>(List<T> items, String nextCursor, boolean hasMore) {}
