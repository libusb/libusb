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

/* libusb_get_device_list scans first, so that an application that detects
 * device changes on its own gets no unplugged device. The removal is reported
 * although the arrival was withheld: LIBUSB_HOTPLUG_ENUMERATE can have told a
 * callback about the device. */
static libusb_testlib_result test_device_list_is_refreshed(void)
{
	struct timeval no_wait = { 0, 0 };
	libusb_context *ctx;
	libusb_device **list = NULL;
	ssize_t i, len = 0;
	bool found = false;
	int counts[2] = { 0, 0 };
	int r;

	if (libusb_init_context(&ctx, NULL, 0) != LIBUSB_SUCCESS)
		return TEST_STATUS_ERROR;

	r = libusb_hotplug_register_callback(ctx,
		LIBUSB_HOTPLUG_EVENT_DEVICE_ARRIVED | LIBUSB_HOTPLUG_EVENT_DEVICE_LEFT,
		0, FAKE_ID, FAKE_ID, LIBUSB_HOTPLUG_MATCH_ANY, count_events, counts, NULL);

	usbi_mutex_static_lock(&active_contexts_lock);
	if (r == LIBUSB_SUCCESS && attach_unplugged_pending_device(ctx) == NULL)
		r = LIBUSB_ERROR_NO_MEM;
	usbi_mutex_static_unlock(&active_contexts_lock);

	if (r == LIBUSB_SUCCESS) {
		len = libusb_get_device_list(ctx, &list);
		r = len < 0 ? (int)len : LIBUSB_SUCCESS;
	}
	for (i = 0; i < len; i++)
		found = found || list[i]->device_descriptor.idVendor == FAKE_ID;
	libusb_free_device_list(list, 1);

	if (r == LIBUSB_SUCCESS)
		r = libusb_handle_events_timeout_completed(ctx, &no_wait, NULL);
	libusb_exit(ctx);

	if (r != LIBUSB_SUCCESS)
		return TEST_STATUS_ERROR;

	if (found || counts[0] != 0 || counts[1] != 1) {
		libusb_testlib_logf("%s, got %d arrivals and %d removals, expected 0 and 1",
			found ? "still listed" : "not listed", counts[0], counts[1]);
		return TEST_STATUS_FAILURE;
	}

	return TEST_STATUS_SUCCESS;
}

/* libusb_init lists a context before the backend has set it up. A scan from
 * another thread must leave it alone until then. */
static libusb_testlib_result test_context_being_created_is_skipped(void)
{
	libusb_context *ctx, *new_ctx;
	libusb_device **list = NULL;
	ssize_t len;

	if (libusb_init_context(&ctx, NULL, 0) != LIBUSB_SUCCESS)
		return TEST_STATUS_ERROR;

	new_ctx = (libusb_context *)calloc(1, PTR_ALIGN(sizeof(*new_ctx)) + usbi_backend.context_priv_size);
	if (new_ctx == NULL) {
		libusb_exit(ctx);
		return TEST_STATUS_ERROR;
	}

	usbi_mutex_static_lock(&active_contexts_lock);
	list_add(&new_ctx->list, &active_contexts_list);
	usbi_mutex_static_unlock(&active_contexts_lock);

	/* crashes on the missing backend if the new context is scanned */
	len = libusb_get_device_list(ctx, &list);
	libusb_free_device_list(list, 1);

	usbi_mutex_static_lock(&active_contexts_lock);
	list_del(&new_ctx->list);
	usbi_mutex_static_unlock(&active_contexts_lock);

	free(new_ctx);
	libusb_exit(ctx);

	return len < 0 ? TEST_STATUS_ERROR : TEST_STATUS_SUCCESS;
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

/* Every scan sets the interface paths of a composite device again, and
 * libusb_get_device_list scans. Other threads can read a path at that time,
 * so the pointer of an unchanged path must stay. This needs an attached
 * composite device with a function that is not HID. */
static libusb_testlib_result test_unchanged_interface_path_is_kept(void)
{
	libusb_context *ctx;
	struct libusb_device *dev, *composite = NULL;
	libusb_device **list = NULL;
	char **slot = NULL;
	const char *path = NULL;
	ssize_t len;
	bool kept;
	int i;

	if (libusb_init_context(&ctx, NULL, 0) != LIBUSB_SUCCESS)
		return TEST_STATUS_ERROR;

	usbi_mutex_static_lock(&active_contexts_lock);
	for_each_device(ctx, dev) {
		struct winusb_device_priv *priv = (struct winusb_device_priv *)usbi_get_device_priv(dev);

		if (!priv->initialized || priv->apib->id != USB_API_COMPOSITE)
			continue;
		for (i = 0; i < USB_MAXINTERFACES && slot == NULL; i++) {
			if (priv->usb_interface[i].path != NULL && priv->usb_interface[i].apib->id != USB_API_HID)
				slot = &priv->usb_interface[i].path;
		}
		if (slot != NULL) {
			composite = libusb_ref_device(dev);
			path = *slot;
			break;
		}
	}
	usbi_mutex_static_unlock(&active_contexts_lock);

	if (composite == NULL) {
		libusb_exit(ctx);
		libusb_testlib_logf("no composite USB device with a function that is not HID attached");
		return TEST_STATUS_SKIP;
	}

	len = libusb_get_device_list(ctx, &list);
	libusb_free_device_list(list, 1);

	usbi_mutex_static_lock(&active_contexts_lock);
	kept = *slot == path;
	usbi_mutex_static_unlock(&active_contexts_lock);

	libusb_unref_device(composite);
	libusb_exit(ctx);

	if (len < 0)
		return TEST_STATUS_ERROR;

	if (!kept) {
		libusb_testlib_logf("the scan replaced an unchanged interface path");
		return TEST_STATUS_FAILURE;
	}

	return TEST_STATUS_SUCCESS;
}

static const libusb_testlib_test tests[] = {
	{ "usable_is_announced", &test_usable_is_announced },
	{ "never_usable_is_not_waited_for", &test_never_usable_is_not_waited_for },
	{ "usability_needs_a_known_driver", &test_usability_needs_a_known_driver },
	{ "unsupported_function_does_not_count", &test_unsupported_function_does_not_count },
	{ "settled_needs_a_newer_scan", &test_settled_needs_a_newer_scan },
	{ "still_coming_up_stays_withheld", &test_still_coming_up_stays_withheld },
	{ "ceiling_is_per_device", &test_ceiling_is_per_device },
	{ "device_list_is_refreshed", &test_device_list_is_refreshed },
	{ "context_being_created_is_skipped", &test_context_being_created_is_skipped },
	{ "removal_during_init_does_not_leak", &test_removal_during_init_does_not_leak },
	{ "replaced_device_reports_removal", &test_replaced_device_reports_removal },
	{ "unchanged_interface_path_is_kept", &test_unchanged_interface_path_is_kept },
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
