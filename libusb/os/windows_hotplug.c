/* -*- Mode: C; indent-tabs-mode:t ; c-basic-offset:4 -*- */
/*
 * windows hotplug backend for libusb 1.0
 * Copyright © 2024 Sylvain Fasel <sylvain@sonatique.net>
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

#include "libusbi.h"
#include "threads_windows.h"

#include "windows_common.h"
#include "windows_hotplug.h"

#include <stdio.h>
#include <dbt.h>

/* The Windows Hotplug system is a two steps process.
 * 1. A hidden window listens for DBT_DEVNODES_CHANGED, which Windows
 *    broadcasts to all top-level windows whenever the device tree changes.
 *    Rapid bursts are coalesced by a short debounce timer, with a maximum
 *    delay ceiling bounding the latency during sustained bursts.
 * 2. Each expiry runs a full re-enumeration via the Windows backend, then
 *    diffs the result: devices no longer present generate DEVICE_LEFT,
 *    newly present devices generate DEVICE_ARRIVED - but only once a scan
 *    has proven them usable, or proven that they never will be, because
 *    Windows makes devices visible before their driver stack is up (see
 *    windows_resolve_pending_announcements). A retry timer re-examines
 *    still-pending devices, and a device withheld for more than
 *    HOTPLUG_SETTLE_MAX_WAIT_MS is announced as-is, so nothing stays
 *    unannounced forever.
 *
 * All of this bookkeeping lives in struct winusb_device_priv, so it only runs
 * for contexts served by the WinUSB backend: a context that selected UsbDk
 * stores a different structure in the same memory (see #1920, item 4).
 */

#define HOTPLUG_DEBOUNCE_TIMER_ID       1
#define HOTPLUG_DEBOUNCE_MS             10
#define HOTPLUG_DEBOUNCE_MAX_DELAY_MS   100

#define HOTPLUG_SETTLE_TIMER_ID         2
#define HOTPLUG_SETTLE_RETRY_MS         500

// libusb_init must not return while a device is still withheld: the
// application enumerates the device list right after, and a device announced
// later would be reported twice. Devices present at startup are settled long
// ago, so this only bounds the rare case of one arriving at the same moment.
#define HOTPLUG_INITIAL_SETTLE_MAX_MS   500
#define HOTPLUG_INITIAL_SETTLE_POLL_MS  100

static ULONGLONG first_debounce_tick;
static HWND windows_event_hwnd;
static HANDLE windows_event_thread_handle;
static DWORD WINAPI windows_event_thread_main(LPVOID lpParam);
static LRESULT CALLBACK windows_proc_callback(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam);

#define log_error(operation) do { \
	usbi_err(NULL, "%s failed with error: %s", operation, windows_error_str(0)); \
} while (0)

int windows_start_event_monitor(void)
{
	// Signaled by the event thread once its notification window exists, so
	// that a failure to bring up the monitor is reported to the caller.
	// Owned by this function; the thread only receives it to signal it,
	// and must not use it after this function returns.
	HANDLE window_ready = CreateEvent(NULL, TRUE, FALSE, NULL);
	if (window_ready == NULL)
	{
		log_error("CreateEvent");
		return LIBUSB_ERROR_OTHER;
	}

	DWORD thread_id;

	windows_event_thread_handle = CreateThread(
		NULL, // Default security descriptor
		0, // Default stack size
		windows_event_thread_main,
		window_ready, // The event the thread signals once its window exists
		0, // Start immediately
		&thread_id // Used to reap the thread if waiting for readiness fails
	);

	if (windows_event_thread_handle == NULL)
	{
		log_error("CreateThread");
		CloseHandle(window_ready);
		return LIBUSB_ERROR_OTHER;
	}

	// Wait until the notification window exists or the thread failed and exited
	HANDLE handles[2] = { window_ready, windows_event_thread_handle };
	int r = LIBUSB_ERROR_OTHER;

	switch (WaitForMultipleObjects(2, handles, FALSE, INFINITE))
	{
	case WAIT_OBJECT_0:
		r = LIBUSB_SUCCESS;
		break;
	case WAIT_OBJECT_0 + 1:
		usbi_err(NULL, "event thread exited before its notification window was created");
		break;
	default:
		log_error("WaitForMultipleObjects");
		// Should not happen with two valid handles, but do not abandon a
		// live thread: a queued WM_QUIT ends its message loop even if it
		// is posted before the loop starts. PostThreadMessage fails until
		// the thread has a message queue, so retry while it is running.
		while (!PostThreadMessage(thread_id, WM_QUIT, 0, 0))
		{
			if (WaitForSingleObject(windows_event_thread_handle, 10) != WAIT_TIMEOUT)
			{
				break; // The thread exited on its own
			}
		}
		WaitForSingleObject(windows_event_thread_handle, INFINITE);
		break;
	}

	if (r != LIBUSB_SUCCESS)
	{
		CloseHandle(windows_event_thread_handle);
		windows_event_thread_handle = NULL;
		windows_event_hwnd = NULL; // May have been set before the thread was reaped
	}

	CloseHandle(window_ready);

	return r;
}

int windows_stop_event_monitor(void)
{
	if (windows_event_thread_handle == NULL)
	{
		// The event monitor is not running, there is nothing to stop
		return LIBUSB_SUCCESS;
	}

	// The WM_CLOSE handler destroys the notification window, which in turn
	// posts WM_QUIT and thereby ends the event thread's message loop.
	SendMessage(windows_event_hwnd, WM_CLOSE, 0, 0);

	int r = LIBUSB_SUCCESS;
	if (WaitForSingleObject(windows_event_thread_handle, INFINITE) != WAIT_OBJECT_0)
	{
		log_error("WaitForSingleObject");
		r = LIBUSB_ERROR_OTHER;
	}

	if (!CloseHandle(windows_event_thread_handle))
	{
		log_error("CloseHandle");
		r = LIBUSB_ERROR_OTHER;
	}

	windows_event_thread_handle = NULL;
	windows_event_hwnd = NULL;

	return r;
}

static int windows_get_device_list(struct libusb_context *ctx)
{
	// note: context device list is protected by active_contexts_lock
	return ((struct windows_context_priv *)usbi_get_context_priv(ctx))->backend->get_device_list(ctx, NULL);
}

// Whether this context is served by the WinUSB backend, i.e. whether its
// devices carry the struct winusb_device_priv this file reads and writes.
// A UsbDk context stores struct usbdk_device_priv in the same memory, where
// these fields would land in the middle of a device ID.
static bool ctx_uses_winusb(struct libusb_context *ctx)
{
	return ((struct windows_context_priv *)usbi_get_context_priv(ctx))->backend == &winusb_backend;
}

enum windows_hotplug_action windows_hotplug_decide(const struct windows_hotplug_state *state,
	bool *observe_settled)
{
	*observe_settled = false;

	if (state->usability == WINDOWS_HOTPLUG_DEVICE_USABLE)
	{
		return WINDOWS_HOTPLUG_ANNOUNCE_USABLE;
	}

	if (state->usability == WINDOWS_HOTPLUG_DEVICE_NEVER_USABLE)
	{
		// A hub, or a device with no matching libusb API: there is no
		// interface path to wait for
		return WINDOWS_HOTPLUG_ANNOUNCE_NOTHING_COMING;
	}

	if (state->settled_before_scan)
	{
		// The driver stack was already settled when an earlier scan ran, and
		// the scan that just finished, whose snapshot was taken after that
		// observation, still produced nothing: nothing is coming
		return WINDOWS_HOTPLUG_ANNOUNCE_NOTHING_COMING;
	}

	if (state->waited_ms >= HOTPLUG_SETTLE_MAX_WAIT_MS)
	{
		return WINDOWS_HOTPLUG_ANNOUNCE_TIMED_OUT;
	}

	// A live observation is not evidence on its own: only a scan started
	// after it can tell whether an interface path was going to appear
	*observe_settled = state->settled_now;

	return WINDOWS_HOTPLUG_WITHHOLD;
}

// Resolve withheld announcements once a scan has run all of its passes.
//
// A withheld device stays attached, so libusb_get_device_list still lists it:
// that is what lets its child devnodes resolve to it while the driver stack
// comes up. libusb_init therefore completes this decision before returning
// (see windows_initial_scan_devices), so that the enumeration performed by
// LIBUSB_HOTPLUG_ENUMERATE never races it.
static void windows_resolve_pending_announcements(struct libusb_context *ctx)
{
	struct libusb_device *dev;

	for_each_device(ctx, dev)
	{
		struct winusb_device_priv *priv = (struct winusb_device_priv *)usbi_get_device_priv(dev);

		if (!priv->initialized || !priv->announce_pending)
		{
			continue;
		}

		struct windows_hotplug_state state;
		bool observe_settled = false;

		state.usability = windows_hotplug_device_usability(dev);
		state.settled_before_scan = priv->settled_observed;
		state.waited_ms = (DWORD)(GetTickCount() - priv->pending_since);
		// Only worth asking Windows while the answer can still change the
		// outcome, and the unsigned difference above stays correct when the
		// tick counter wraps.
		state.settled_now = (state.usability == WINDOWS_HOTPLUG_DEVICE_NOT_YET && !priv->settled_observed)
			? windows_hotplug_device_settled(dev) : false;

		switch (windows_hotplug_decide(&state, &observe_settled))
		{
		case WINDOWS_HOTPLUG_ANNOUNCE_USABLE:
		case WINDOWS_HOTPLUG_ANNOUNCE_NOTHING_COMING:
			if (state.usability == WINDOWS_HOTPLUG_DEVICE_NOT_YET)
			{
				usbi_dbg(ctx, "device '%s' settled without becoming usable, announcing it as-is", priv->dev_id);
			}
			priv->announce_pending = false;
			break;

		case WINDOWS_HOTPLUG_ANNOUNCE_TIMED_OUT:
			usbi_warn(ctx, "device '%s' did not become usable within %d ms, announcing it as-is",
				priv->dev_id, HOTPLUG_SETTLE_MAX_WAIT_MS);
			priv->announce_pending = false;
			break;

		default:
			priv->settled_observed = priv->settled_observed || observe_settled;
			usbi_dbg(ctx, "deferring arrival of device '%s' until its driver stack has settled", priv->dev_id);
			break;
		}

		if (!priv->announce_pending)
		{
			// Queues nothing during libusb_init, where hotplug_ready is not set yet
			usbi_hotplug_notification(ctx, dev, LIBUSB_HOTPLUG_EVENT_DEVICE_ARRIVED);
		}
	}
}

static bool ctx_has_pending_announcement(struct libusb_context *ctx, bool *needs_wait)
{
	struct libusb_device *dev;
	bool pending = false;

	if (needs_wait != NULL)
	{
		*needs_wait = false;
	}

	for_each_device(ctx, dev)
	{
		const struct winusb_device_priv *priv = (const struct winusb_device_priv *)usbi_get_device_priv(dev);

		if (!priv->initialized || !priv->announce_pending)
		{
			continue;
		}

		pending = true;

		if (needs_wait != NULL && !priv->settled_observed)
		{
			*needs_wait = true;
		}
	}

	return pending;
}

// Remove a device that was unplugged, or that a scan replaces with a new one.
// DEVICE_LEFT does not depend on DEVICE_ARRIVED having been fired: a callback
// registered with LIBUSB_HOTPLUG_ENUMERATE while the device was withheld has
// already been told about it. Until libusb_init has set hotplug_ready no event
// is queued, so nothing would drop the initial ref.
void windows_remove_device(struct libusb_device *dev)
{
	struct winusb_device_priv *priv = (struct winusb_device_priv *)usbi_get_device_priv(dev);

	if (priv->initialized && usbi_atomic_load(&usbi_device_ctx(dev)->hotplug_ready))
	{
		usbi_disconnect_device(dev); // fires DEVICE_LEFT
	}
	else
	{
		usbi_detach_device(dev);
		libusb_unref_device(dev);
	}
}

// Scan, then remove every device the scan did not encounter. A failed scan
// removes nothing.
int windows_rescan(struct libusb_context *ctx)
{
	struct libusb_device *dev, *next_dev;

	for_each_device(ctx, dev)
	{
		struct winusb_device_priv *priv = (struct winusb_device_priv *)usbi_get_device_priv(dev);

		priv->seen_during_scan = false;
	}

	const int ret = windows_get_device_list(ctx);
	if (ret != LIBUSB_SUCCESS)
	{
		return ret;
	}

	for_each_device_safe(ctx, dev, next_dev)
	{
		struct winusb_device_priv *priv = (struct winusb_device_priv *)usbi_get_device_priv(dev);

		if (!priv->seen_during_scan)
		{
			windows_remove_device(dev);
		}
	}

	return LIBUSB_SUCCESS;
}

void windows_initial_scan_devices(struct libusb_context *ctx)
{
	struct libusb_device *dev;

	usbi_mutex_static_lock(&active_contexts_lock);

	((struct windows_context_priv *)usbi_get_context_priv(ctx))->initial_scan_started = true;

	int ret = windows_get_device_list(ctx);
	if (ret != LIBUSB_SUCCESS)
	{
		usbi_err(ctx, "hotplug failed to retrieve initial list with error: %s", libusb_error_name(ret));
	}

	if (ctx_uses_winusb(ctx))
	{
		// These devices reach the application through LIBUSB_HOTPLUG_ENUMERATE,
		// which simply lists what is attached. The announcement decision must
		// therefore be complete before returning: a device left pending would
		// be enumerated while still unusable, then announced a second time by
		// the scan that releases it.
		const DWORD start = GetTickCount();

		for (;;)
		{
			bool needs_wait = false;

			// One resolve per scan, never two: releasing a device because an
			// earlier resolve saw it settled requires an interface snapshot
			// taken after that observation, which only a new scan provides.
			windows_resolve_pending_announcements(ctx);

			if (!ctx_has_pending_announcement(ctx, &needs_wait))
			{
				break;
			}

			if ((DWORD)(GetTickCount() - start) >= HOTPLUG_INITIAL_SETTLE_MAX_MS)
			{
				// Bounded: libusb_init cannot wait on a driver stack forever.
				// What is left is listed as it is, which is what a build
				// without this deferral does for every device anyway.
				usbi_dbg(ctx, "some devices were still coming up after %d ms, listing them as they are",
					HOTPLUG_INITIAL_SETTLE_MAX_MS);
				break;
			}

			// Only give time to a device that is still being brought up. One
			// already seen settled just needs the fresh snapshot below. This
			// is the only place that waits while holding active_contexts_lock,
			// and only for a device arriving as libusb starts.
			if (needs_wait)
			{
				Sleep(HOTPLUG_INITIAL_SETTLE_POLL_MS);
			}

			// This rescan is the one the next resolve uses, so it must be
			// able to tell that a pending device was unplugged while we
			// waited: such a device is dropped rather than left in the list
			// the application enumerates once libusb_init returns.
			ret = windows_rescan(ctx);
			if (ret != LIBUSB_SUCCESS)
			{
				usbi_err(ctx, "hotplug failed to refresh the initial list with error: %s", libusb_error_name(ret));
				break;
			}
		}

		for_each_device(ctx, dev)
		{
			struct winusb_device_priv *priv = (struct winusb_device_priv *)usbi_get_device_priv(dev);

			if (priv->initialized)
			{
				// Part of the list the application enumerates, whether or not
				// it settled in time: no DEVICE_ARRIVED for it later.
				priv->announce_pending = false;
			}
		}
	}

	usbi_mutex_static_unlock(&active_contexts_lock);
}

static void windows_refresh_device_list(struct libusb_context *ctx)
{
	if (!ctx_uses_winusb(ctx))
	{
		// Every field used below belongs to struct winusb_device_priv, and a
		// UsbDk context stores something else there: reading them would
		// interpret a device ID as flags and pointers, and writing them would
		// corrupt that ID. Keep the device list current (the UsbDk backend
		// announces its own arrivals through usbi_connect_device) and leave
		// hotplug support for that backend to #1920, item 4.
		const int usbdk_ret = windows_get_device_list(ctx);
		if (usbdk_ret != LIBUSB_SUCCESS)
		{
			usbi_err(ctx, "hotplug failed to retrieve current list with error: %s", libusb_error_name(usbdk_ret));
		}
		return;
	}

	const int ret = windows_rescan(ctx);
	if (ret != LIBUSB_SUCCESS)
	{
		usbi_err(ctx, "hotplug failed to retrieve current list with error: %s", libusb_error_name(ret));
		return;
	}

	windows_resolve_pending_announcements(ctx);
}

// Returns true when at least one device is still waiting to be announced.
static bool windows_refresh_device_list_for_all_ctx(void)
{
	bool pending = false;

	usbi_mutex_static_lock(&active_contexts_lock);

	struct libusb_context *ctx;
	for_each_context(ctx)
	{
		// libusb_init lists a context before windows_init has set its backend.
		// The initial scan is still to come, so skipping it loses no change.
		if (!((struct windows_context_priv *)usbi_get_context_priv(ctx))->initial_scan_started)
		{
			continue;
		}

		windows_refresh_device_list(ctx);

		if (ctx_uses_winusb(ctx) && ctx_has_pending_announcement(ctx, NULL))
		{
			pending = true;
		}
	}

	usbi_mutex_static_unlock(&active_contexts_lock);

	return pending;
}

// An application that detects device changes on its own can ask for the list
// before the event thread has scanned.
void windows_hotplug_poll(void)
{
	if (windows_refresh_device_list_for_all_ctx())
	{
		// Only the event thread can arm the retry timer: have it scan as well
		PostMessage(windows_event_hwnd, WM_DEVICECHANGE, DBT_DEVNODES_CHANGED, 0);
	}
}

// Run a scan and keep the retry timer in step with it. Event thread only.
static void windows_scan_for_hotplug_events(HWND hwnd)
{
	// Whether to retry is decided by the device list itself, not by what this
	// scan did: a scan that failed leaves its devices pending and therefore
	// keeps the timer armed, instead of silently dropping the retry.
	if (windows_refresh_device_list_for_all_ctx())
	{
		SetTimer(hwnd, HOTPLUG_SETTLE_TIMER_ID, HOTPLUG_SETTLE_RETRY_MS, NULL);
	}
	else
	{
		KillTimer(hwnd, HOTPLUG_SETTLE_TIMER_ID);
	}
}

#define WND_CLASS_NAME TEXT("libusb-1.0-windows-hotplug")

// Window classes are keyed by the (name, hInstance) pair. Use this libusb
// copy's own module handle rather than the executable's, so that independent
// copies of libusb within one process (e.g. one linked statically into the
// application and one bundled as a DLL by a plugin) each register their own
// class instead of colliding on ERROR_CLASS_ALREADY_EXISTS.
static HINSTANCE get_hotplug_instance(void)
{
	// Cached so that RegisterClass, CreateWindow and UnregisterClass are
	// guaranteed to use the same handle. No synchronization needed: all
	// callers run on the event thread, and successive event threads are
	// serialized by the join in windows_stop_event_monitor.
	static HINSTANCE hotplug_instance;

	if (hotplug_instance == NULL)
	{
		// Resolve the module containing this libusb copy from the address of
		// one of its statics (works for both the DLL and static-linked cases).
		if (!GetModuleHandleEx(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
			GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
			(LPCTSTR)&windows_event_hwnd, &hotplug_instance))
		{
			log_error("GetModuleHandleEx");
		}
	}

	return hotplug_instance;
}

static bool init_wnd_class(void)
{
	WNDCLASS wndClass = { 0 };
	wndClass.lpfnWndProc = windows_proc_callback;
	wndClass.hInstance = get_hotplug_instance();
	wndClass.lpszClassName = WND_CLASS_NAME;

	if (!RegisterClass(&wndClass))
	{
		if (GetLastError() == ERROR_CLASS_ALREADY_EXISTS)
		{
			// A registration left behind by an abnormally terminated event
			// thread of this same libusb copy (the class is keyed to this
			// module, and orderly shutdowns unregister it). It is still
			// backed by this module's windows_proc_callback, so reuse it.
			usbi_warn(NULL, "hotplug window class was already registered");
			return true;
		}

		log_error("event thread: RegisterClass");
		return false;
	}

	return true;
}

static DWORD WINAPI windows_event_thread_main(LPVOID lpParam)
{
	HANDLE window_ready = (HANDLE)lpParam;

	usbi_dbg(NULL, "windows event thread entering");

	if (!init_wnd_class())
	{
		return (DWORD)-1;
	}

	windows_event_hwnd = CreateWindow(
		WND_CLASS_NAME,
		TEXT(""),
		0,
		0, 0, 0, 0,
		NULL, NULL,
		get_hotplug_instance(),
		NULL);

	if (windows_event_hwnd == NULL)
	{
		log_error("event thread: CreateWindow");
		UnregisterClass(WND_CLASS_NAME, get_hotplug_instance());
		return (DWORD)-1;
	}

	// Unblock windows_start_event_monitor: the monitor is now operational.
	// The event handle is owned by windows_start_event_monitor and must not
	// be used after this point.
	SetEvent(window_ready);

	MSG msg;
	BOOL ret_val;

	// Note: no window handle filter here. The documentation only guarantees
	// that WM_QUIT is retrieved regardless of the message-range filter; with
	// a window handle filter, clean termination would instead depend on
	// GetMessage failing with -1 once the notification window (the filter)
	// has been destroyed. With a NULL filter the loop simply ends on WM_QUIT.
	while ((ret_val = GetMessage(&msg, NULL, 0, 0)) != 0)
	{
		if (ret_val == -1)
		{
			log_error("event thread: GetMessage");
			break;
		}

		TranslateMessage(&msg);
		DispatchMessage(&msg);
	}

	// Window classes are process-global and survive both the destruction of
	// the window and the end of this thread. If the class were left behind,
	// restarting the event monitor (libusb_exit followed by libusb_init)
	// would fail RegisterClass with ERROR_CLASS_ALREADY_EXISTS and hotplug
	// events would never be delivered again. See issue #1862.
	if (!UnregisterClass(WND_CLASS_NAME, get_hotplug_instance()))
	{
		log_error("event thread: UnregisterClass");
	}

	usbi_dbg(NULL, "windows event thread exiting");

	return 0;
}

static LRESULT CALLBACK windows_proc_callback(
	HWND hwnd,
	UINT message,
	WPARAM wParam,
	LPARAM lParam)
{
	switch (message)
	{
	case WM_DEVICECHANGE:
		if (wParam == DBT_DEVNODES_CHANGED)
		{
			if (first_debounce_tick == 0)
			{
				// First event in a new burst — record the time and start the debounce timer.
				first_debounce_tick = GetTickCount64();
				SetTimer(hwnd, HOTPLUG_DEBOUNCE_TIMER_ID, HOTPLUG_DEBOUNCE_MS, NULL);
			}
			else if (GetTickCount64() - first_debounce_tick >= HOTPLUG_DEBOUNCE_MAX_DELAY_MS)
			{
				// Maximum delay reached — force an immediate scan so devices
				// are not invisible for the entire duration of a sustained burst.
				KillTimer(hwnd, HOTPLUG_DEBOUNCE_TIMER_ID);
				first_debounce_tick = 0;
				windows_scan_for_hotplug_events(hwnd);
			}
			else
			{
				// Still within the max-delay window — reset the debounce timer.
				SetTimer(hwnd, HOTPLUG_DEBOUNCE_TIMER_ID, HOTPLUG_DEBOUNCE_MS, NULL);
			}
			return TRUE;
		}
		return DefWindowProc(hwnd, message, wParam, lParam);

	case WM_TIMER:
		if (wParam == HOTPLUG_DEBOUNCE_TIMER_ID)
		{
			KillTimer(hwnd, HOTPLUG_DEBOUNCE_TIMER_ID);
			first_debounce_tick = 0;
			windows_scan_for_hotplug_events(hwnd);
			return 0;
		}
		if (wParam == HOTPLUG_SETTLE_TIMER_ID)
		{
			KillTimer(hwnd, HOTPLUG_SETTLE_TIMER_ID);
			windows_scan_for_hotplug_events(hwnd);
			return 0;
		}
		return DefWindowProc(hwnd, message, wParam, lParam);

	case WM_CLOSE:
		KillTimer(hwnd, HOTPLUG_DEBOUNCE_TIMER_ID);
		KillTimer(hwnd, HOTPLUG_SETTLE_TIMER_ID);
		first_debounce_tick = 0;
		if (!DestroyWindow(hwnd))
		{
			log_error("DestroyWindow");
		}
		return 0;

	case WM_DESTROY:
		PostQuitMessage(0);
		return 0;

	default:
		return DefWindowProc(hwnd, message, wParam, lParam);
	}
}
