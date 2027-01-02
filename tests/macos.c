/* -*- Mode: C; indent-tabs-mode:nil -*- */
/*
 * Unit tests for libusb_set_option
 * Copyright © 2023 Nathan Hjelm <hjelmn@cs.unm.edu>
 * Copyright © 2023 Google, LLC. All rights reserved.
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
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#include "config.h"

#include <stdbool.h>
#include <stdlib.h>
#include <stdio.h>
#include <inttypes.h>
#include <string.h>
#include "libusbi.h"
#include "libusb_testlib.h"

#define LIBUSB_TEST_CLEAN_EXIT(code) \
  do {                               \
    if (test_ctx != NULL) {          \
      libusb_exit(test_ctx);         \
    }                                \
    unsetenv("LIBUSB_DEBUG");        \
    return (code);                   \
  } while (0)

/**
 * Fail the test if the expression does not evaluate to LIBUSB_SUCCESS.
 */
#define LIBUSB_TEST_RETURN_ON_ERROR(expr)                       \
  do {                                                          \
    int _result = (expr);                                       \
    if (LIBUSB_SUCCESS != _result) {                            \
      libusb_testlib_logf("Not success (%s) at %s:%d", #expr,   \
                          __FILE__, __LINE__);                  \
      LIBUSB_TEST_CLEAN_EXIT(TEST_STATUS_FAILURE);              \
    }                                                           \
  } while (0)

/**
 * Use relational operator to compare two values and fail the test if the
 * comparison is false. Intended to compare integer or pointer types.
 *
 * Example: LIBUSB_EXPECT(==, 0, 1) -> fail, LIBUSB_EXPECT(==, 0, 0) -> ok.
 */
#define LIBUSB_EXPECT(operator, lhs, rhs)                               \
  do {                                                                  \
    int64_t _lhs = (lhs), _rhs = (rhs);                                 \
    if (!(_lhs operator _rhs)) {                                        \
      libusb_testlib_logf("Expected %s (%" PRId64 ") " #operator        \
                          " %s (%" PRId64 ") at %s:%d", #lhs,           \
                          (int64_t)(intptr_t)_lhs, #rhs,                \
                          (int64_t)(intptr_t)_rhs, __FILE__,            \
                          __LINE__);                                    \
      LIBUSB_TEST_CLEAN_EXIT(TEST_STATUS_FAILURE);                      \
    }                                                                   \
  } while (0)


extern uint32_t libusb_testonly_fake_running_version;
extern uint32_t libusb_testonly_using_running_interface_version;
extern uint32_t libusb_testonly_using_running_device_version;
extern bool libusb_testonly_clear_running_version_cache;

static libusb_testlib_result test_macos_version_fallback(void) {
  libusb_context *test_ctx = NULL;
  libusb_testonly_fake_running_version = 100001;
  libusb_testonly_clear_running_version_cache = true;

  LIBUSB_TEST_RETURN_ON_ERROR(libusb_init_context(&test_ctx, /*options=*/NULL,
                                                  /*num_options=*/0));
  LIBUSB_EXPECT(==, libusb_testonly_using_running_interface_version, 220);
  LIBUSB_EXPECT(==, libusb_testonly_using_running_device_version, 197);

  libusb_exit(test_ctx);
  test_ctx = NULL;

  libusb_testonly_fake_running_version = 100900;

  LIBUSB_TEST_RETURN_ON_ERROR(libusb_init_context(&test_ctx, /*options=*/NULL,
                                                  /*num_options=*/0));
  LIBUSB_EXPECT(==, libusb_testonly_using_running_interface_version, 650);
  LIBUSB_EXPECT(==, libusb_testonly_using_running_device_version, 650);

  libusb_exit(test_ctx);
  test_ctx = NULL;

  libusb_testonly_fake_running_version = 101200;

  LIBUSB_TEST_RETURN_ON_ERROR(libusb_init_context(&test_ctx, /*options=*/NULL,
                                                  /*num_options=*/0));
  LIBUSB_EXPECT(==, libusb_testonly_using_running_interface_version, 800);
  LIBUSB_EXPECT(==, libusb_testonly_using_running_device_version, 650);

  libusb_exit(test_ctx);
  test_ctx = NULL;

  // Test a version smaller than 10.0. Initialization should fail.
  libusb_testonly_fake_running_version = 99999;

  int error = libusb_init_context(&test_ctx, /*options=*/NULL,
                                  /*num_options=*/0);
  LIBUSB_EXPECT(!=, error, LIBUSB_SUCCESS);


  LIBUSB_TEST_CLEAN_EXIT(TEST_STATUS_SUCCESS);
}

struct transfer_length_case {
  const char *name;
  unsigned char type;
  int length;
  uint16_t wLength;
  int num_iso_packets;
  unsigned int iso_packet_length;
  int expected;
};

// The fake handle has no claimed interface. A transfer that passes the length
// checks fails in the endpoint lookup with LIBUSB_ERROR_NOT_FOUND, before I/O.
static const struct transfer_length_case transfer_length_cases[] = {
  { "bulk", LIBUSB_TRANSFER_TYPE_BULK, 64, 0, 0, 0, LIBUSB_ERROR_NOT_FOUND },
  { "bulk, zero length", LIBUSB_TRANSFER_TYPE_BULK, 0, 0, 0, 0, LIBUSB_ERROR_NOT_FOUND },
  { "bulk, negative length", LIBUSB_TRANSFER_TYPE_BULK, -1, 0, 0, 0, LIBUSB_ERROR_INVALID_PARAM },
  { "interrupt, negative length", LIBUSB_TRANSFER_TYPE_INTERRUPT, -1, 0, 0, 0, LIBUSB_ERROR_INVALID_PARAM },
  { "stream, negative length", LIBUSB_TRANSFER_TYPE_BULK_STREAM, -1, 0, 0, 0, LIBUSB_ERROR_INVALID_PARAM },

  { "control, no data", LIBUSB_TRANSFER_TYPE_CONTROL, 8, 0, 0, 0, LIBUSB_ERROR_NOT_FOUND },
  { "control, exact fit", LIBUSB_TRANSFER_TYPE_CONTROL, 8 + 258, 258, 0, 0, LIBUSB_ERROR_NOT_FOUND },
  { "control, wLength one too large", LIBUSB_TRANSFER_TYPE_CONTROL, 8 + 258, 259, 0, 0, LIBUSB_ERROR_INVALID_PARAM },
  { "control, short setup packet", LIBUSB_TRANSFER_TYPE_CONTROL, 7, 0, 0, 0, LIBUSB_ERROR_INVALID_PARAM },
  { "control, negative length", LIBUSB_TRANSFER_TYPE_CONTROL, -1, 0, 0, 0, LIBUSB_ERROR_INVALID_PARAM },

  { "iso, exact fit", LIBUSB_TRANSFER_TYPE_ISOCHRONOUS, 4 * 192, 0, 4, 192, LIBUSB_ERROR_NOT_FOUND },
  { "iso, packets one byte too large", LIBUSB_TRANSFER_TYPE_ISOCHRONOUS, 4 * 192 - 1, 0, 4, 192, LIBUSB_ERROR_INVALID_PARAM },
  { "iso, largest packet", LIBUSB_TRANSFER_TYPE_ISOCHRONOUS, UINT16_MAX, 0, 1, UINT16_MAX, LIBUSB_ERROR_NOT_FOUND },
  { "iso, packet over 16 bits", LIBUSB_TRANSFER_TYPE_ISOCHRONOUS, UINT16_MAX + 1, 0, 1, UINT16_MAX + 1, LIBUSB_ERROR_INVALID_PARAM },
  // The sum of the packet lengths is 65534 modulo 2^32.
  { "iso, sum over 32 bits", LIBUSB_TRANSFER_TYPE_ISOCHRONOUS, UINT16_MAX, 0, 65538, UINT16_MAX, LIBUSB_ERROR_INVALID_PARAM },
  { "iso, no packets", LIBUSB_TRANSFER_TYPE_ISOCHRONOUS, 64, 0, 0, 0, LIBUSB_ERROR_INVALID_PARAM },
  { "iso, negative length", LIBUSB_TRANSFER_TYPE_ISOCHRONOUS, -1, 0, 1, 0, LIBUSB_ERROR_INVALID_PARAM },
};

static int submit_transfer_length_case(libusb_device_handle *handle, const struct transfer_length_case *test) {
  const size_t size = test->length > 0 ? (size_t)test->length : 0;
  unsigned char setup[LIBUSB_CONTROL_SETUP_SIZE];
  struct libusb_transfer *transfer = libusb_alloc_transfer(test->num_iso_packets);
  // No slack, so that AddressSanitizer catches reads past the given length.
  unsigned char *buffer = calloc(1, size > 0 ? size : 1);

  if (transfer == NULL || buffer == NULL) {
    libusb_free_transfer(transfer);
    free(buffer);
    return LIBUSB_ERROR_NO_MEM;
  }

  if (test->type == LIBUSB_TRANSFER_TYPE_CONTROL) {
    libusb_fill_control_setup(setup, LIBUSB_ENDPOINT_IN, 0, 0, 0, test->wLength);
    memcpy(buffer, setup, size < sizeof(setup) ? size : sizeof(setup));
  }

  transfer->dev_handle = handle;
  transfer->endpoint = LIBUSB_ENDPOINT_IN | 1;
  transfer->type = test->type;
  transfer->buffer = buffer;
  transfer->length = test->length;
  transfer->num_iso_packets = test->num_iso_packets;
  libusb_set_iso_packet_lengths(transfer, test->iso_packet_length);

  int result = libusb_submit_transfer(transfer);

  libusb_free_transfer(transfer);
  free(buffer);

  return result;
}

static libusb_testlib_result test_macos_transfer_lengths(void) {
  libusb_context *test_ctx = NULL;
  libusb_testonly_fake_running_version = 101200;
  libusb_testonly_clear_running_version_cache = true;

  LIBUSB_TEST_RETURN_ON_ERROR(libusb_init_context(&test_ctx, /*options=*/NULL,
                                                  /*num_options=*/0));

  libusb_device *dev = usbi_alloc_device(test_ctx, 0);
  libusb_device_handle *handle = calloc(1, PTR_ALIGN(sizeof(*handle)) + usbi_backend.device_handle_priv_size);
  LIBUSB_EXPECT(!=, (intptr_t)dev, 0);
  LIBUSB_EXPECT(!=, (intptr_t)handle, 0);

  usbi_mutex_init(&handle->lock);
  handle->dev = dev;

  int failures = 0;
  for (size_t i = 0; i < sizeof(transfer_length_cases) / sizeof(transfer_length_cases[0]); ++i) {
    const struct transfer_length_case *test = &transfer_length_cases[i];
    int result = submit_transfer_length_case(handle, test);

    if (result != test->expected) {
      libusb_testlib_logf("%s: expected %s, got %s", test->name,
                          libusb_error_name(test->expected), libusb_error_name(result));
      ++failures;
    }
  }

  usbi_mutex_destroy(&handle->lock);
  free(handle);
  libusb_unref_device(dev);

  LIBUSB_EXPECT(==, failures, 0);

  LIBUSB_TEST_CLEAN_EXIT(TEST_STATUS_SUCCESS);
}

static const libusb_testlib_test tests[] = {
  { "test_macos_version_fallback", &test_macos_version_fallback },
  { "test_macos_transfer_lengths", &test_macos_transfer_lengths },
  LIBUSB_NULL_TEST
};

int main(int argc, const char *argv[])
{
  return libusb_testlib_run_tests(argc, argv, tests);
}
