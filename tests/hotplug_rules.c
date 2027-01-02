/* -*- Mode: C; indent-tabs-mode:t ; c-basic-offset:8 -*- */
/*
 * libusb test: the rules deciding when a withheld hotplug announcement is
 * released on Windows
 *
 * Copyright © 2026 Sylvain Fasel <sylvain@sonatique.net>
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

#include <stdio.h>
#include <stdlib.h>

#include "libusb_testlib.h"

#if defined(LIBUSB_WINDOWS_HOTPLUG)

#include <string.h>
#include <windows.h>
#include <setupapi.h>

#include "libusbi.h"
/* The backend headers, in the order the backend includes them. This test
 * does not use the DLL entry points windows_winusb.h declares as statics. */
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
#endif
#include "os/windows_winusb.h"
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
#include "os/windows_hotplug.h"

/* Windows makes a device visible before its driver stack is up, so libusb
 * withholds DEVICE_ARRIVED until a scan proves the device usable, or proves
 * that nothing usable is coming. Those rules live in windows_hotplug_decide()
 * so that they can be checked here: every rule case is a state a real device
 * goes through, and none of them needs hardware, a driver installation, or
 * the five seconds the ceiling describes. */

static unsigned int failures;

static const char *action_name(enum windows_hotplug_action action)
{
	switch (action) {
	case WINDOWS_HOTPLUG_WITHHOLD:			return "withhold";
	case WINDOWS_HOTPLUG_ANNOUNCE_USABLE:		return "announce usable";
	case WINDOWS_HOTPLUG_ANNOUNCE_NOTHING_COMING:	return "announce, nothing coming";
	case WINDOWS_HOTPLUG_ANNOUNCE_TIMED_OUT:	return "announce, timed out";
	default:					return "unknown";
	}
}

static struct windows_hotplug_state state_of(enum windows_hotplug_usability usability,
	bool settled_before_scan, bool settled_now, DWORD waited_ms)
{
	struct windows_hotplug_state state;

	state.usability = usability;
	state.settled_before_scan = settled_before_scan;
	state.settled_now = settled_now;
	state.waited_ms = waited_ms;

	return state;
}

static void check(const char *what, const struct windows_hotplug_state *state,
	enum windows_hotplug_action expected_action, bool expected_observe)
{
	bool observe = !expected_observe;	/* the callee must write it */
	enum windows_hotplug_action action = windows_hotplug_decide(state, &observe);

	if (action != expected_action || observe != expected_observe) {
		libusb_testlib_logf("%s: got '%s' (observe %d), expected '%s' (observe %d)",
			what, action_name(action), (int)observe,
			action_name(expected_action), (int)expected_observe);
		failures++;
	}
}

/* A device the scan could open is announced, whatever its driver stack is
 * doing at this instant. */
static libusb_testlib_result test_usable_is_announced(void)
{
	struct windows_hotplug_state state;

	failures = 0;

	state = state_of(WINDOWS_HOTPLUG_DEVICE_USABLE, false, false, 0);
	check("usable, nothing else known", &state, WINDOWS_HOTPLUG_ANNOUNCE_USABLE, false);

	state = state_of(WINDOWS_HOTPLUG_DEVICE_USABLE, true, true, HOTPLUG_SETTLE_MAX_WAIT_MS * 2);
	check("usable, everything else set", &state, WINDOWS_HOTPLUG_ANNOUNCE_USABLE, false);

	return failures ? TEST_STATUS_FAILURE : TEST_STATUS_SUCCESS;
}

/* A hub, or a device with no matching libusb API, has no interface path to
 * wait for, so it must not be held back by the settle wait. */
static libusb_testlib_result test_never_usable_is_not_waited_for(void)
{
	struct windows_hotplug_state state;

	failures = 0;

	state = state_of(WINDOWS_HOTPLUG_DEVICE_NEVER_USABLE, false, false, 0);
	check("never usable, just withheld", &state, WINDOWS_HOTPLUG_ANNOUNCE_NOTHING_COMING, false);

	state = state_of(WINDOWS_HOTPLUG_DEVICE_NEVER_USABLE, false, true, 10);
	check("never usable, settled now", &state, WINDOWS_HOTPLUG_ANNOUNCE_NOTHING_COMING, false);

	return failures ? TEST_STATUS_FAILURE : TEST_STATUS_SUCCESS;
}

static char fake_path[] = "fake";

/* A device whose private data libusb places right after struct libusb_device,
 * in the same layout the allocation gives it. */
static struct libusb_device *fake_device(uint8_t api, bool device_path)
{
	static union {
		struct libusb_device dev;
		unsigned char bytes[PTR_ALIGN(sizeof(struct libusb_device)) + sizeof(struct winusb_device_priv)];
	} fake;
	struct winusb_device_priv *priv;

	memset(&fake, 0, sizeof(fake));
	priv = (struct winusb_device_priv *)usbi_get_device_priv(&fake.dev);
	priv->apib = &usb_api_backend[api];
	priv->path = device_path ? fake_path : NULL;

	return &fake.dev;
}

static void fake_interface(struct libusb_device *dev, unsigned int index,
	uint8_t api, int sub_api, bool has_path)
{
	struct winusb_device_priv *priv = (struct winusb_device_priv *)usbi_get_device_priv(dev);

	priv->usb_interface[index].apib = &usb_api_backend[api];
	priv->usb_interface[index].sub_api = sub_api;
	priv->usb_interface[index].path = has_path ? fake_path : NULL;
}

/* What the usability helper concludes from the state a scan left in the
 * backend private data. */
static enum windows_hotplug_usability usability_of(uint8_t api, bool device_path,
	uint8_t interface_api, int interface_sub_api, bool interface_path, bool settled_observed)
{
	struct libusb_device *dev = fake_device(api, device_path);

	fake_interface(dev, 0, interface_api, interface_sub_api, interface_path);
	((struct winusb_device_priv *)usbi_get_device_priv(dev))->settled_observed = settled_observed;

	return windows_hotplug_device_usability(dev);
}

/* The backend only learns a device's driver once a scan has found its device
 * interface, which Windows registers when that driver starts. Before that, as
 * on a first plug while Windows still installs the driver, the device must
 * count as not yet usable, never as one libusb has no API for. */
static libusb_testlib_result test_usability_needs_a_known_driver(void)
{
	static const struct {
		const char *what;
		uint8_t api;
		bool device_path;
		uint8_t interface_api;
		int interface_sub_api;
		bool interface_path;
		bool settled_observed;
		enum windows_hotplug_usability expected;
	} cases[] = {
		{ "driver not started yet", USB_API_UNSUPPORTED, false, USB_API_UNSUPPORTED, SUB_API_NOTSET, false, false, WINDOWS_HOTPLUG_DEVICE_NOT_YET },
		{ "driver libusb has no API for", USB_API_UNSUPPORTED, true, USB_API_UNSUPPORTED, SUB_API_NOTSET, false, false, WINDOWS_HOTPLUG_DEVICE_NEVER_USABLE },
		{ "composite, functions coming up", USB_API_COMPOSITE, true, USB_API_UNSUPPORTED, SUB_API_NOTSET, false, false, WINDOWS_HOTPLUG_DEVICE_NOT_YET },
		{ "composite, only a WinUSB function is up", USB_API_COMPOSITE, true, USB_API_WINUSBX, SUB_API_WINUSB, true, false, WINDOWS_HOTPLUG_DEVICE_NOT_YET },
		{ "composite, only a HID function is up", USB_API_COMPOSITE, true, USB_API_HID, SUB_API_NOTSET, true, false, WINDOWS_HOTPLUG_DEVICE_NOT_YET },
		{ "settled composite, WinUSB function", USB_API_COMPOSITE, true, USB_API_WINUSBX, SUB_API_WINUSB, true, true, WINDOWS_HOTPLUG_DEVICE_USABLE },
		{ "settled composite, HID function", USB_API_COMPOSITE, true, USB_API_HID, SUB_API_NOTSET, true, true, WINDOWS_HOTPLUG_DEVICE_USABLE },
		{ "settled composite, unsupported function only", USB_API_COMPOSITE, true, USB_API_UNSUPPORTED, SUB_API_NOTSET, true, true, WINDOWS_HOTPLUG_DEVICE_NOT_YET },
		{ "settled composite, WinUSB path without sub-API", USB_API_COMPOSITE, true, USB_API_WINUSBX, SUB_API_NOTSET, true, true, WINDOWS_HOTPLUG_DEVICE_NOT_YET },
		{ "HID", USB_API_HID, true, USB_API_HID, SUB_API_NOTSET, true, false, WINDOWS_HOTPLUG_DEVICE_USABLE },
		{ "WinUSB", USB_API_WINUSBX, true, USB_API_UNSUPPORTED, SUB_API_NOTSET, false, false, WINDOWS_HOTPLUG_DEVICE_USABLE },
	};
	size_t i;

	failures = 0;

	for (i = 0; i < ARRAYSIZE(cases); i++) {
		enum windows_hotplug_usability got =
			usability_of(cases[i].api, cases[i].device_path, cases[i].interface_api,
				cases[i].interface_sub_api, cases[i].interface_path,
				cases[i].settled_observed);

		if (got != cases[i].expected) {
			libusb_testlib_logf("%s: got usability %d, expected %d",
				cases[i].what, (int)got, (int)cases[i].expected);
			failures++;
		}
	}

	return failures ? TEST_STATUS_FAILURE : TEST_STATUS_SUCCESS;
}

/* The ordering rule: a device seen settled by a live query cannot be declared
 * hopeless on the strength of that query, because the scan that just ran took
 * its interface snapshot before it. Only the next scan can conclude. */
static libusb_testlib_result test_settled_needs_a_newer_scan(void)
{
	struct windows_hotplug_state state;

	failures = 0;

	/* this scan could not have seen an interface registered while it ran */
	state = state_of(WINDOWS_HOTPLUG_DEVICE_NOT_YET, false, true, 20);
	check("settled now, first time", &state, WINDOWS_HOTPLUG_WITHHOLD, true);

	/* the next scan, started after that observation, still found nothing */
	state = state_of(WINDOWS_HOTPLUG_DEVICE_NOT_YET, true, true, 40);
	check("settled before this scan", &state, WINDOWS_HOTPLUG_ANNOUNCE_NOTHING_COMING, false);

	/* unless an interface did appear in the meantime */
	state = state_of(WINDOWS_HOTPLUG_DEVICE_USABLE, true, true, 40);
	check("interface appeared after all", &state, WINDOWS_HOTPLUG_ANNOUNCE_USABLE, false);

	return failures ? TEST_STATUS_FAILURE : TEST_STATUS_SUCCESS;
}

/* A device that is still coming up keeps its announcement withheld, and a
 * scan that brought no news, which is what a failed scan looks like, must not
 * change that. */
static libusb_testlib_result test_still_coming_up_stays_withheld(void)
{
	struct windows_hotplug_state state;
	unsigned int scan;

	failures = 0;

	for (scan = 0; scan < 5; scan++) {
		state = state_of(WINDOWS_HOTPLUG_DEVICE_NOT_YET, false, false, 100 * scan);
		check("still coming up", &state, WINDOWS_HOTPLUG_WITHHOLD, false);
	}

	return failures ? TEST_STATUS_FAILURE : TEST_STATUS_SUCCESS;
}

/* The give-up ceiling belongs to each device: one that has been waiting for
 * seconds must not drag with it a device that just started waiting. */
static libusb_testlib_result test_ceiling_is_per_device(void)
{
	struct windows_hotplug_state waiting_long, waiting_briefly;

	failures = 0;

	waiting_long = state_of(WINDOWS_HOTPLUG_DEVICE_NOT_YET, false, false, HOTPLUG_SETTLE_MAX_WAIT_MS);
	waiting_briefly = state_of(WINDOWS_HOTPLUG_DEVICE_NOT_YET, false, false, 100);

	check("device at the ceiling", &waiting_long, WINDOWS_HOTPLUG_ANNOUNCE_TIMED_OUT, false);
	check("device that just arrived", &waiting_briefly, WINDOWS_HOTPLUG_WITHHOLD, false);

	/* just below the ceiling is still a wait */
	waiting_long.waited_ms = HOTPLUG_SETTLE_MAX_WAIT_MS - 1;
	check("one millisecond short", &waiting_long, WINDOWS_HOTPLUG_WITHHOLD, false);

	return failures ? TEST_STATUS_FAILURE : TEST_STATUS_SUCCESS;
}

/* usbccgp creates a device interface path per function, including functions
 * served by an in-box driver libusb has no API for. Such a path says nothing
 * about libusb_open, so it must not release the announcement: the device stays
 * withheld until a function libusb can open appears on a later scan. */
static libusb_testlib_result test_unsupported_function_does_not_count(void)
{
	struct libusb_device *dev = fake_device(USB_API_COMPOSITE, true);
	struct windows_hotplug_state state;
	bool observe = false;
	enum windows_hotplug_action action;

	failures = 0;

	fake_interface(dev, 0, USB_API_UNSUPPORTED, SUB_API_NOTSET, true);

	state = state_of(windows_hotplug_device_usability(dev), false, false, 0);
	action = windows_hotplug_decide(&state, &observe);
	if (action != WINDOWS_HOTPLUG_WITHHOLD) {
		libusb_testlib_logf("unsupported function path: got '%s', expected 'withhold'",
			action_name(action));
		failures++;
	}

	/* the WinUSB function appears, on a scan started after the stack settled */
	fake_interface(dev, 1, USB_API_WINUSBX, SUB_API_WINUSB, true);
	((struct winusb_device_priv *)usbi_get_device_priv(dev))->settled_observed = true;

	state = state_of(windows_hotplug_device_usability(dev), true, false, 120);
	action = windows_hotplug_decide(&state, &observe);
	if (action != WINDOWS_HOTPLUG_ANNOUNCE_USABLE) {
		libusb_testlib_logf("supported sibling appeared: got '%s', expected 'announce usable'",
			action_name(action));
		failures++;
	}

	return failures ? TEST_STATUS_FAILURE : TEST_STATUS_SUCCESS;
}

/* The vendor and product ID of a device no machine has */
#define FAKE_ID	0xFFFF

static int LIBUSB_CALL count_events(libusb_context *ctx, libusb_device *dev,
	libusb_hotplug_event event, void *user_data)
{
	int *counts = (int *)user_data;	/* arrivals, then removals */

	(void)ctx;
	(void)dev;
	counts[event == LIBUSB_HOTPLUG_EVENT_DEVICE_LEFT]++;

	return 0;
}

/* A withheld device as a scan leaves it, except that no later scan finds it */
static struct libusb_device *attach_unplugged_pending_device(struct libusb_context *ctx)
{
	struct libusb_device *dev = usbi_alloc_device(ctx, 0xFFFFFFFFUL);
	struct winusb_device_priv *priv;

	if (dev == NULL)
		return NULL;

	priv = winusb_device_priv_init(dev);
	priv->initialized = true;
	priv->announce_pending = true;
	dev->device_descriptor.idVendor = FAKE_ID;
	dev->device_descriptor.idProduct = FAKE_ID;
	usbi_attach_device(dev);

	return dev;
}

/* LIBUSB_HOTPLUG_ENUMERATE reports every attached device, including one whose
 * announcement is still withheld: a callback registered between two scans must
 * then also be told when that device is unplugged before its release. */
static libusb_testlib_result test_enumerated_pending_device_reports_removal(void)
{
	struct timeval no_wait = { 0, 0 };
	libusb_context *ctx;
	int counts[2] = { 0, 0 };
	int r = LIBUSB_ERROR_NO_MEM;

	if (libusb_init_context(&ctx, NULL, 0) != LIBUSB_SUCCESS)
		return TEST_STATUS_ERROR;

	/* keeps the monitor from scanning in between */
	usbi_mutex_static_lock(&active_contexts_lock);
	if (attach_unplugged_pending_device(ctx) != NULL) {
		r = libusb_hotplug_register_callback(ctx,
			LIBUSB_HOTPLUG_EVENT_DEVICE_ARRIVED | LIBUSB_HOTPLUG_EVENT_DEVICE_LEFT,
			LIBUSB_HOTPLUG_ENUMERATE, FAKE_ID, FAKE_ID, LIBUSB_HOTPLUG_MATCH_ANY,
			count_events, counts, NULL);
		if (r == LIBUSB_SUCCESS)
			r = windows_rescan(ctx);
	}
	usbi_mutex_static_unlock(&active_contexts_lock);

	if (r == LIBUSB_SUCCESS)
		r = libusb_handle_events_timeout_completed(ctx, &no_wait, NULL);
	libusb_exit(ctx);

	if (r != LIBUSB_SUCCESS)
		return TEST_STATUS_ERROR;

	if (counts[0] != 1 || counts[1] != 1) {
		libusb_testlib_logf("got %d arrivals and %d removals, expected 1 and 1", counts[0], counts[1]);
		return TEST_STATUS_FAILURE;
	}

	return TEST_STATUS_SUCCESS;
}

/* During libusb_init no event can be queued yet, so nothing would drop the
 * reference DEVICE_LEFT normally carries: the removal has to release it. */
static libusb_testlib_result test_removal_during_init_does_not_leak(void)
{
	libusb_context *ctx;
	struct libusb_device *dev;
	int r = LIBUSB_ERROR_NO_MEM;
	long refs = 0;

	if (libusb_init_context(&ctx, NULL, 0) != LIBUSB_SUCCESS)
		return TEST_STATUS_ERROR;

	usbi_mutex_static_lock(&active_contexts_lock);
	usbi_atomic_store(&ctx->hotplug_ready, 0);	/* as during the initial scan */
	dev = attach_unplugged_pending_device(ctx);
	if (dev != NULL) {
		libusb_ref_device(dev);
		r = windows_rescan(ctx);
		refs = (long)usbi_atomic_load(&dev->refcnt);
		libusb_unref_device(dev);
	}
	usbi_atomic_store(&ctx->hotplug_ready, 1);
	usbi_mutex_static_unlock(&active_contexts_lock);
	libusb_exit(ctx);

	if (r != LIBUSB_SUCCESS)
		return TEST_STATUS_ERROR;

	if (refs != 1) {
		libusb_testlib_logf("%ld references left, expected only the one this test holds", refs);
		return TEST_STATUS_FAILURE;
	}

	return TEST_STATUS_SUCCESS;
}

/* After a driver change the scan finds another class GUID and replaces the
 * device: the old one must be reported as gone, and released. This needs an
 * attached device that is not a hub, only to have a scan find it again. */
static libusb_testlib_result test_replaced_device_reports_removal(void)
{
	struct timeval no_wait = { 0, 0 };
	libusb_context *ctx;
	struct libusb_device *dev, *old = NULL;
	struct winusb_device_priv *priv = NULL;
	int counts[2] = { 0, 0 };
	int r = LIBUSB_SUCCESS;
	long refs;

	if (libusb_init_context(&ctx, NULL, 0) != LIBUSB_SUCCESS)
		return TEST_STATUS_ERROR;

	usbi_mutex_static_lock(&active_contexts_lock);
	for_each_device(ctx, dev) {
		priv = (struct winusb_device_priv *)usbi_get_device_priv(dev);
		if (priv->initialized && priv->apib->id != USB_API_HUB) {
			old = libusb_ref_device(dev);
			break;
		}
	}
	if (old != NULL) {
		priv->class_guid.Data1 = ~priv->class_guid.Data1;
		r = libusb_hotplug_register_callback(ctx, LIBUSB_HOTPLUG_EVENT_DEVICE_LEFT, 0,
			old->device_descriptor.idVendor, old->device_descriptor.idProduct,
			LIBUSB_HOTPLUG_MATCH_ANY, count_events, counts, NULL);
		if (r == LIBUSB_SUCCESS)
			r = windows_rescan(ctx);
	}
	usbi_mutex_static_unlock(&active_contexts_lock);

	if (old == NULL) {
		libusb_exit(ctx);
		libusb_testlib_logf("no USB device attached besides hubs");
		return TEST_STATUS_SKIP;
	}

	if (r == LIBUSB_SUCCESS)
		r = libusb_handle_events_timeout_completed(ctx, &no_wait, NULL);
	refs = (long)usbi_atomic_load(&old->refcnt);
	libusb_unref_device(old);
	libusb_exit(ctx);

	if (r != LIBUSB_SUCCESS)
		return TEST_STATUS_ERROR;

	if (counts[1] != 1 || refs != 1) {
		libusb_testlib_logf("got %d removals and %ld references left, expected 1 and 1", counts[1], refs);
		return TEST_STATUS_FAILURE;
	}

	return TEST_STATUS_SUCCESS;
}

/* libusb_init fills the device list through the WinUSB backend, so a context
 * must not switch to UsbDk, which keeps other private data for each device.
 * This can only fail on a computer with UsbDk installed. */
static libusb_testlib_result test_usbdk_is_refused(void)
{
	libusb_context *ctx;
	int r;

	if (libusb_init_context(&ctx, NULL, 0) != LIBUSB_SUCCESS)
		return TEST_STATUS_ERROR;

	r = libusb_set_option(ctx, LIBUSB_OPTION_USE_USBDK);
	libusb_exit(ctx);

	if (r != LIBUSB_ERROR_NOT_FOUND) {
		libusb_testlib_logf("got %s, expected LIBUSB_ERROR_NOT_FOUND", libusb_error_name(r));
		return TEST_STATUS_FAILURE;
	}

	return TEST_STATUS_SUCCESS;
}

/* What a scan did with a device after a test changed its arrival date */
struct restart_outcome {
	int removals; /* DEVICE_LEFT events for its VID and PID */
	bool kept; /* the scan did not replace it */
	long refs; /* references left on it, the one of the test excluded */
	int old_bus, new_bus; /* new_bus is -1 if no device took its place */
};

/* Scans after changing the arrival date that libusb remembers for one attached
 * device: a root hub, or a device that is not a hub. The date becomes another
 * date, or unknown. */
static libusb_testlib_result rescan_with_arrival_date(bool root_hub, bool known,
	struct restart_outcome *outcome)
{
	struct timeval no_wait = { 0, 0 };
	libusb_context *ctx;
	struct libusb_device *dev, *old = NULL, *found;
	struct winusb_device_priv *priv = NULL;
	int counts[2] = { 0, 0 };
	int r = LIBUSB_SUCCESS;

	if (libusb_init_context(&ctx, NULL, 0) != LIBUSB_SUCCESS)
		return TEST_STATUS_ERROR;

	usbi_mutex_static_lock(&active_contexts_lock);
	for_each_device(ctx, dev) {
		priv = (struct winusb_device_priv *)usbi_get_device_priv(dev);
		if (priv->initialized && (root_hub ? priv->root_hub : priv->apib->id != USB_API_HUB) &&
				(priv->arrival_date.dwLowDateTime | priv->arrival_date.dwHighDateTime) != 0) {
			old = libusb_ref_device(dev);
			break;
		}
	}
	if (old != NULL) {
		if (known)
			priv->arrival_date.dwLowDateTime ^= 1;
		else
			memset(&priv->arrival_date, 0, sizeof(priv->arrival_date));
		r = libusb_hotplug_register_callback(ctx, LIBUSB_HOTPLUG_EVENT_DEVICE_LEFT, 0,
			old->device_descriptor.idVendor, old->device_descriptor.idProduct,
			LIBUSB_HOTPLUG_MATCH_ANY, count_events, counts, NULL);
		if (r == LIBUSB_SUCCESS)
			r = windows_rescan(ctx);
		found = usbi_get_device_by_session_id(ctx, old->session_data);
		outcome->kept = (found == old);
		outcome->old_bus = old->bus_number;
		outcome->new_bus = (found != NULL) ? found->bus_number : -1;
		libusb_unref_device(found);
	}
	usbi_mutex_static_unlock(&active_contexts_lock);

	if (old == NULL) {
		libusb_exit(ctx);
		libusb_testlib_logf("no suitable USB device with an arrival date attached");
		return TEST_STATUS_SKIP;
	}

	if (r == LIBUSB_SUCCESS)
		r = libusb_handle_events_timeout_completed(ctx, &no_wait, NULL);
	outcome->removals = counts[1];
	outcome->refs = (long)usbi_atomic_load(&old->refcnt) - 1;
	libusb_unref_device(old);
	libusb_exit(ctx);

	return (r == LIBUSB_SUCCESS) ? TEST_STATUS_SUCCESS : TEST_STATUS_ERROR;
}

/* A device that restarts keeps its instance ID, so the scan finds the libusb
 * device it had before, and nothing but the arrival date shows that Windows
 * enumerated it again: the old device must be reported as gone, released, and
 * replaced. */
static libusb_testlib_result test_restarted_device_is_replaced(void)
{
	struct restart_outcome o;
	libusb_testlib_result result = rescan_with_arrival_date(false, true, &o);

	if (result != TEST_STATUS_SUCCESS)
		return result;

	if (o.removals != 1 || o.kept || o.new_bus < 0 || o.refs != 0) {
		libusb_testlib_logf("got %d removals, device %s, %ld references left, expected 1, replaced and 0",
			o.removals, o.kept ? "kept" : (o.new_bus < 0) ? "not replaced" : "replaced", o.refs);
		return TEST_STATUS_FAILURE;
	}

	return TEST_STATUS_SUCCESS;
}

/* Where Windows gives no arrival date, a scan has nothing to compare: it must
 * keep the device, not replace it on every scan. */
static libusb_testlib_result test_unknown_arrival_date_keeps_device(void)
{
	struct restart_outcome o;
	libusb_testlib_result result = rescan_with_arrival_date(false, false, &o);

	if (result != TEST_STATUS_SUCCESS)
		return result;

	if (o.removals != 0 || !o.kept) {
		libusb_testlib_logf("got %d removals, device %s, expected 0 and kept",
			o.removals, o.kept ? "kept" : "replaced");
		return TEST_STATUS_FAILURE;
	}

	return TEST_STATUS_SUCCESS;
}

/* The scan counts the buses it meets. A root hub that it replaces must not be
 * counted twice, or its new device, and the buses after it, get another
 * number. */
static libusb_testlib_result test_restarted_root_hub_keeps_bus_number(void)
{
	struct restart_outcome o;
	libusb_testlib_result result = rescan_with_arrival_date(true, true, &o);

	if (result != TEST_STATUS_SUCCESS)
		return result;

	if (o.kept || o.new_bus != o.old_bus) {
		libusb_testlib_logf("root hub %s, bus %d became bus %d, expected replaced and the same bus",
			o.kept ? "kept" : "replaced", o.old_bus, o.new_bus);
		return TEST_STATUS_FAILURE;
	}

	return TEST_STATUS_SUCCESS;
}

/* The device whose arrival date change_date_before_gen_pass() changes */
static struct winusb_device_priv *late_restart_priv;

/* Stands for a device that restarts while a scan runs. The debug message that
 * starts the GEN pass is the only place where a test can act between the
 * passes of a scan. */
static void LIBUSB_CALL change_date_before_gen_pass(libusb_context *ctx,
	enum libusb_log_level level, const char *str)
{
	UNUSED(ctx);
	UNUSED(level);

	if (late_restart_priv != NULL && strstr(str, "ENUM pass GEN") != NULL) {
		late_restart_priv->arrival_date.dwLowDateTime ^= 1;
		late_restart_priv = NULL;
	}
}

/* The GEN pass of a scan comes after the passes that find the device
 * interfaces. A device that restarts between them must stay until the next
 * scan: a device that the GEN pass put in its place would have no interface
 * path, and an application could not open it. */
static libusb_testlib_result test_late_restart_waits_for_next_scan(void)
{
	struct timeval no_wait = { 0, 0 };
	libusb_context *ctx;
	struct libusb_device *dev, *old = NULL, *found;
	struct winusb_device_priv *priv = NULL;
	int counts[2] = { 0, 0 };
	int r;
	bool date_changed = false, kept = false, replaced = false, has_path = false;

	if (libusb_init_context(&ctx, NULL, 0) != LIBUSB_SUCCESS)
		return TEST_STATUS_ERROR;

	r = libusb_set_option(ctx, LIBUSB_OPTION_LOG_LEVEL, LIBUSB_LOG_LEVEL_DEBUG);
	libusb_set_log_cb(ctx, change_date_before_gen_pass, LIBUSB_LOG_CB_GLOBAL | LIBUSB_LOG_CB_CONTEXT);

	usbi_mutex_static_lock(&active_contexts_lock);
	for_each_device(ctx, dev) {
		priv = (struct winusb_device_priv *)usbi_get_device_priv(dev);
		if (priv->initialized && priv->apib->id != USB_API_HUB && priv->path != NULL &&
				(priv->arrival_date.dwLowDateTime | priv->arrival_date.dwHighDateTime) != 0) {
			old = libusb_ref_device(dev);
			break;
		}
	}
	if (old != NULL && r == LIBUSB_SUCCESS)
		r = libusb_hotplug_register_callback(ctx, LIBUSB_HOTPLUG_EVENT_DEVICE_LEFT, 0,
			old->device_descriptor.idVendor, old->device_descriptor.idProduct,
			LIBUSB_HOTPLUG_MATCH_ANY, count_events, counts, NULL);
	if (old != NULL && r == LIBUSB_SUCCESS) {
		late_restart_priv = priv;
		r = windows_rescan(ctx);
		date_changed = (late_restart_priv == NULL);
		late_restart_priv = NULL;
		found = usbi_get_device_by_session_id(ctx, old->session_data);
		kept = (found == old);
		libusb_unref_device(found);
	}
	if (date_changed && r == LIBUSB_SUCCESS) {
		r = windows_rescan(ctx);
		found = usbi_get_device_by_session_id(ctx, old->session_data);
		if (found != NULL && found != old) {
			replaced = true;
			has_path = ((struct winusb_device_priv *)usbi_get_device_priv(found))->path != NULL;
		}
		libusb_unref_device(found);
	}
	usbi_mutex_static_unlock(&active_contexts_lock);

	if (old != NULL && r == LIBUSB_SUCCESS)
		r = libusb_handle_events_timeout_completed(ctx, &no_wait, NULL);
	libusb_unref_device(old);
	libusb_exit(ctx);
	libusb_set_log_cb(NULL, NULL, LIBUSB_LOG_CB_GLOBAL);

	if (r != LIBUSB_SUCCESS)
		return TEST_STATUS_ERROR;

	if (old == NULL) {
		libusb_testlib_logf("no USB device with an interface path and an arrival date attached besides hubs");
		return TEST_STATUS_SKIP;
	}

	if (!date_changed) {
		libusb_testlib_logf("this build gives no debug messages to a log callback");
		return TEST_STATUS_SKIP;
	}

	if (!kept) {
		libusb_testlib_logf("the scan that saw the date change in its GEN pass replaced the device");
		return TEST_STATUS_FAILURE;
	}

	if (!replaced || !has_path || counts[1] != 1) {
		libusb_testlib_logf("after the next scan: device %s, %s interface path, %d removals, expected replaced, with and 1",
			replaced ? "replaced" : "not replaced", has_path ? "with" : "without", counts[1]);
		return TEST_STATUS_FAILURE;
	}

	return TEST_STATUS_SUCCESS;
}

static const libusb_testlib_test tests[] = {
	{ "usbdk_is_refused", &test_usbdk_is_refused },
	{ "usable_is_announced", &test_usable_is_announced },
	{ "never_usable_is_not_waited_for", &test_never_usable_is_not_waited_for },
	{ "usability_needs_a_known_driver", &test_usability_needs_a_known_driver },
	{ "unsupported_function_does_not_count", &test_unsupported_function_does_not_count },
	{ "settled_needs_a_newer_scan", &test_settled_needs_a_newer_scan },
	{ "still_coming_up_stays_withheld", &test_still_coming_up_stays_withheld },
	{ "ceiling_is_per_device", &test_ceiling_is_per_device },
	{ "enumerated_pending_device_reports_removal", &test_enumerated_pending_device_reports_removal },
	{ "removal_during_init_does_not_leak", &test_removal_during_init_does_not_leak },
	{ "replaced_device_reports_removal", &test_replaced_device_reports_removal },
	{ "restarted_device_is_replaced", &test_restarted_device_is_replaced },
	{ "unknown_arrival_date_keeps_device", &test_unknown_arrival_date_keeps_device },
	{ "restarted_root_hub_keeps_bus_number", &test_restarted_root_hub_keeps_bus_number },
	{ "late_restart_waits_for_next_scan", &test_late_restart_waits_for_next_scan },
	LIBUSB_NULL_TEST
};

#else

static libusb_testlib_result test_not_applicable(void)
{
	libusb_testlib_logf("built without Windows hotplug support");
	return TEST_STATUS_SKIP;
}

static const libusb_testlib_test tests[] = {
	{ "not_applicable", &test_not_applicable },
	LIBUSB_NULL_TEST
};

#endif

int main(int argc, const char *argv[])
{
	return libusb_testlib_run_tests(argc, argv, tests);
}
