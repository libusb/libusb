/* -*- Mode: C; indent-tabs-mode:t ; c-basic-offset:8 -*- */
/*
 * Fuzz the sysfs/usbfs descriptor-blob parsing in libusb/os/linux_usbfs.c.
 * Copyright © 2026 Arthur Chan <arthur.chan@adalogics.com>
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

/*
 * On Linux libusb learns a device's descriptors from the kernel: either the
 * sysfs "descriptors" attribute or a read of the usbfs device node. The
 * kernel passes through descriptor bytes reported by the (potentially
 * hostile) device, so parse_config_descriptors() and seek_to_next_config()
 * operate on attacker-influenced data. Both have file-local linkage and need
 * a struct libusb_device with its linux_device_priv, so this target includes
 * the backend source directly (same unity-include approach as
 * fuzz_descriptor_parsers) and drives both the usbfs and sysfs modes on
 * every input.
 *
 * Built as part of the OSS-Fuzz integration; not exercised by the autotools
 * test suite.
 */

/* config.h must be included first: it selects _GNU_SOURCE (and
 * HAVE_LIBUDEV), which the system headers and the backend wiring below
 * both depend on. */
#include "config.h"

#if defined(__linux__)

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "libusbi.h"
#include "../../libusb/os/linux_usbfs.c"

/* Stub the hotplug backend selected at configure time: linux_udev.c and
 * linux_netlink.c are not part of this unity build, but linux_usbfs.c
 * references the selected backend's entry points. */
#if defined(HAVE_LIBUDEV)
int linux_udev_start_event_monitor(void) { return -1; }
int linux_udev_stop_event_monitor(void) { return -1; }
int linux_udev_scan_devices(struct libusb_context *ctx) { (void)ctx; return -1; }
void linux_udev_hotplug_poll(void) {}
#else
int linux_netlink_start_event_monitor(void) { return -1; }
int linux_netlink_stop_event_monitor(void) { return -1; }
void linux_netlink_hotplug_poll(void) {}
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct libusb_device *dev;
    struct linux_device_priv *priv;
    uint8_t *copy;
    size_t dev_sz = PTR_ALIGN(sizeof(*dev)) + sizeof(struct linux_device_priv);

    /* Need at least a device descriptor; the blob is exactly what the
     * kernel file would contain: device descriptor followed by the raw
     * configuration descriptor stream. */
    if (size < LIBUSB_DT_DEVICE_SIZE || size > 8192)
        return 0;

    /* Fresh exact-size copies so any byte read past the end is caught. */
    dev = calloc(1, dev_sz);
    copy = malloc(size);
    if (!dev || !copy) {
        free(dev);
        free(copy);
        return 0;
    }
    memcpy(copy, data, size);

    priv = (struct linux_device_priv *)usbi_get_device_priv(dev);
    priv->descriptors = copy;
    priv->descriptors_len = size;

    /* Pass 1: usbfs mode (no sysfs directory). */
    priv->sysfs_dir = NULL;
    parse_config_descriptors(dev);
    free(priv->config_descriptors);
    priv->config_descriptors = NULL;

    /* Pass 2: sysfs mode, exercising seek_to_next_config() when the device
     * claims more than one configuration. */
    priv->sysfs_dir = (char *)"/sys/devices/mock";
    parse_config_descriptors(dev);
    free(priv->config_descriptors);
    priv->config_descriptors = NULL;

    free(copy);
    free(dev);
    return 0;
}

#else
/* linux_usbfs.c is Linux-only; there is nothing to fuzz on other hosts. */
typedef int dummy_translation_unit_t;
#endif
