/* -*- Mode: C; indent-tabs-mode:nil -*- */
/*
 * Darwin transfer timeout byte accounting
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 */

#ifndef LIBUSB_DARWIN_TIMEOUT_H
#define LIBUSB_DARWIN_TIMEOUT_H

#include <stdbool.h>
#include <stdint.h>

/*
 * Apple documents the async read/write callback's arg0 as the number of
 * bytes actually transferred, including when the transfer times out, so
 * this returns that count.
 *
 * macOS 15 on Apple Silicon was observed reporting the full requested
 * length, with the buffer untouched, on a kIOUSBTransactionTimeout of a
 * ReadPipeAsyncTO transfer (the MT7961 reproduction). This returns zero
 * for that case only. Partial counts, and every other call, keep the
 * reported count.
 */
static inline uint32_t darwin_timeout_transferred(bool raw_timeout,
                                                  bool read_pipe_to,
                                                  uint32_t reported,
                                                  uint32_t length)
{
  if (raw_timeout && read_pipe_to && reported == length)
    return 0;
  return reported;
}

#endif /* LIBUSB_DARWIN_TIMEOUT_H */
