/* -*- Mode: C; indent-tabs-mode:t ; c-basic-offset:4 -*- */
/*
 * Regression tests for the WinUSB lazy-open ownership decisions.
 *
 * These run the functions in libusb/os/winusb_iface_ref.h, which
 * windows_winusb.c calls on the submit, completion, claim, and dispatch
 * paths. No Windows device or driver is required.
 *
 *   make winusb_lazy && ./winusb_lazy
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#include <stdio.h>
#include <string.h>

#include "os/winusb_iface_ref.h"

static int failures;

static void expect(int cond, const char *name)
{
	if (!cond) {
		fprintf(stderr, "FAIL %s\n", name);
		failures++;
	}
}

/* --- simulated device, using the same decisions as the backend --- */

#define SIM_N	4
#define API_WINUSB	3

struct sim_iface {
	int api;
	bool api_open;
	bool dev_open;
	bool parent_only;
	int auto_users;
	bool claimed;
	int root;
};

struct sim_xfer {
	int iface;
	bool release;
};

static bool sim_open(const struct sim_iface *iface)
{
	return iface->api_open && iface->dev_open;
}

static void sim_close_root(struct sim_iface *ifaces, int root)
{
	bool child_open = false;
	int i;

	for (i = 0; i < SIM_N; i++) {
		if ((i != root) && (ifaces[i].root == root) && ifaces[i].api_open)
			child_open = true;
	}
	if (winusb_root_stays_open(ifaces[root].api_open, ifaces[root].parent_only, child_open))
		return;
	ifaces[root].api_open = false;
	ifaces[root].dev_open = false;
	ifaces[root].parent_only = false;
	ifaces[root].auto_users = 0;
}

static void sim_free_interface(struct sim_iface *ifaces, int iface)
{
	int root = ifaces[iface].root;

	if (iface == root) {
		ifaces[iface].parent_only = true;
	} else {
		ifaces[iface].api_open = false;
		ifaces[iface].dev_open = false;
		ifaces[iface].claimed = false;
	}
	sim_close_root(ifaces, root);
}

/* Mirrors auto_initialize() + the transfer flag it records. */
static int sim_submit(struct sim_iface *ifaces, struct sim_xfer *xfer, int requested)
{
	int i;
	int chosen = -1;
	bool opened_now = false;
	bool exact = (requested >= 0);

	xfer->iface = -1;
	xfer->release = false;

	if (exact) {
		if ((requested >= SIM_N) || (ifaces[requested].api != API_WINUSB))
			return -1;
	} else {
		for (i = 0; i < SIM_N; i++) {
			if ((ifaces[i].api == API_WINUSB) && sim_open(&ifaces[i])) {
				chosen = i;
				break;
			}
		}
	}

	if (chosen < 0) {
		int first = exact ? requested : 0;
		int last = exact ? requested + 1 : SIM_N;

		for (i = first; i < last; i++) {
			if (ifaces[i].api != API_WINUSB)
				continue;
			opened_now = !sim_open(&ifaces[i]);
			if (opened_now) {
				ifaces[i].api_open = true;
				ifaces[i].dev_open = true;
				ifaces[i].parent_only = false;
			}
			chosen = i;
			break;
		}
	}
	if (chosen < 0)
		return -1;

	xfer->iface = chosen;
	if (winusb_auto_should_acquire(opened_now, ifaces[chosen].parent_only, ifaces[chosen].auto_users)) {
		ifaces[chosen].parent_only = false;
		ifaces[chosen].auto_users++;
		xfer->release = true;
	}
	return 0;
}

/* Mirrors auto_deinitialize(), used for both completion and submit failure. */
static void sim_complete(struct sim_iface *ifaces, struct sim_xfer *xfer)
{
	struct sim_iface *iface;

	if (!xfer->release)
		return;
	xfer->release = false;
	iface = &ifaces[xfer->iface];
	if (iface->auto_users <= 0)
		return;
	iface->auto_users--;
	if ((iface->auto_users == 0) && !iface->claimed)
		sim_free_interface(ifaces, xfer->iface);
}

static void test_acquire_rules(void)
{
	expect(winusb_auto_should_acquire(true, false, 0), "just opened takes a use");
	expect(winusb_auto_should_acquire(false, false, 1), "second transfer joins an automatic user");
	expect(winusb_auto_should_acquire(false, true, 0), "parent_only root takes a use");
	expect(!winusb_auto_should_acquire(false, false, 0), "explicit claim takes no use");
}

static void test_overlapping_transfers(void)
{
	struct sim_iface ifaces[SIM_N];
	struct sim_xfer first, second;

	memset(ifaces, 0, sizeof(ifaces));
	ifaces[1].api = API_WINUSB;
	ifaces[1].root = 1;

	expect(sim_submit(ifaces, &first, 1) == 0, "first submit");
	expect(sim_submit(ifaces, &second, 1) == 0, "second submit");
	expect(ifaces[1].auto_users == 2, "both transfers hold the interface");
	expect(first.release && second.release, "each transfer recorded its use");

	sim_complete(ifaces, &first);
	expect(sim_open(&ifaces[1]), "first completion leaves the second transfer's handle open");
	expect(ifaces[1].auto_users == 1, "one automatic user remains");

	sim_complete(ifaces, &second);
	expect(!sim_open(&ifaces[1]), "last completion closes the function");
	expect(ifaces[1].auto_users == 0, "no automatic user remains");
}

static void test_single_transfer_closes(void)
{
	struct sim_iface ifaces[SIM_N];
	struct sim_xfer xfer;

	memset(ifaces, 0, sizeof(ifaces));
	ifaces[1].api = API_WINUSB;
	ifaces[1].root = 1;

	expect(sim_submit(ifaces, &xfer, 1) == 0, "single submit");
	expect(ifaces[1].auto_users == 1, "single transfer holds a use");
	sim_complete(ifaces, &xfer);
	expect(!sim_open(&ifaces[1]), "single completion closes the function");
}

static void test_submit_failure_releases(void)
{
	struct sim_iface ifaces[SIM_N];
	struct sim_xfer xfer;

	memset(ifaces, 0, sizeof(ifaces));
	ifaces[0].api = API_WINUSB;
	ifaces[0].root = 0;

	expect(sim_submit(ifaces, &xfer, 0) == 0, "submit before driver rejects");
	/* Submission failure calls the same release as completion. */
	sim_complete(ifaces, &xfer);
	expect(!sim_open(&ifaces[0]), "failed submission releases the function");
}

static void test_claimed_interface_is_not_acquired(void)
{
	struct sim_iface ifaces[SIM_N];
	struct sim_xfer xfer;

	memset(ifaces, 0, sizeof(ifaces));
	ifaces[0].api = API_WINUSB;
	ifaces[0].api_open = true;
	ifaces[0].dev_open = true;
	ifaces[0].claimed = true;
	ifaces[0].root = 0;

	expect(sim_submit(ifaces, &xfer, 0) == 0, "control on a claimed interface");
	expect(!xfer.release, "claimed interface records no automatic use");
	expect(ifaces[0].auto_users == 0, "claim count stays zero");
	sim_complete(ifaces, &xfer);
	expect(sim_open(&ifaces[0]) && ifaces[0].claimed, "completion does not release the claim");
}

static void test_parent_only_survives_child_release(void)
{
	struct sim_iface ifaces[SIM_N];
	struct sim_xfer xfer;

	memset(ifaces, 0, sizeof(ifaces));
	/* IAD root kept only because interface 1 is claimed. */
	ifaces[0].api = API_WINUSB;
	ifaces[0].api_open = true;
	ifaces[0].dev_open = true;
	ifaces[0].parent_only = true;
	ifaces[0].root = 0;
	ifaces[1].api = API_WINUSB;
	ifaces[1].api_open = true;
	ifaces[1].dev_open = true;
	ifaces[1].claimed = true;
	ifaces[1].root = 0;

	expect(sim_submit(ifaces, &xfer, 0) == 0, "control uses the parent_only root");
	expect(xfer.release, "parent_only root records a use");
	expect(!ifaces[0].parent_only, "the control transfer is a direct user");
	expect(ifaces[0].auto_users == 1, "root has one automatic user");

	/* Last child released while the control transfer is still pending. */
	ifaces[1].claimed = false;
	sim_free_interface(ifaces, 1);
	expect(sim_open(&ifaces[0]), "releasing the last child keeps the root the transfer uses");

	sim_complete(ifaces, &xfer);
	expect(!sim_open(&ifaces[0]), "completing the transfer then closes the idle root");
}

static void test_device_recipient_joins_open_interface(void)
{
	struct sim_iface ifaces[SIM_N];
	struct sim_xfer first, second;

	memset(ifaces, 0, sizeof(ifaces));
	ifaces[0].api = API_WINUSB;
	ifaces[0].root = 0;
	ifaces[1].api = API_WINUSB;
	ifaces[1].root = 1;

	expect(sim_submit(ifaces, &first, -1) == 0, "device recipient opens the first interface");
	expect(first.iface == 0, "scan selects interface 0");
	expect(sim_submit(ifaces, &second, -1) == 0, "second device recipient");
	expect(second.iface == 0, "second transfer joins interface 0");
	expect(!sim_open(&ifaces[1]), "interface 1 stays closed");
	expect(ifaces[0].auto_users == 2, "both device recipients hold interface 0");

	sim_complete(ifaces, &first);
	expect(sim_open(&ifaces[0]), "one device recipient still in flight");
	sim_complete(ifaces, &second);
	expect(!sim_open(&ifaces[0]), "both device recipients finished");
}

static void test_root_stays_open(void)
{
	expect(winusb_root_stays_open(true, false, false), "direct user keeps the root");
	expect(winusb_root_stays_open(true, true, true), "a child keeps a parent_only root");
	expect(!winusb_root_stays_open(true, true, false), "idle parent_only root can close");
	expect(!winusb_root_stays_open(false, false, false), "failed open with only a file handle can close");
}

static void test_claim_rollback(void)
{
	struct winusb_claim_rollback rollback;

	rollback = winusb_claim_rollback(false, true);
	expect(rollback.free_interface && rollback.release_driver_claim,
		"fresh claim rolls back the driver claim and the function");

	rollback = winusb_claim_rollback(true, true);
	expect(!rollback.free_interface && rollback.release_driver_claim,
		"existing user keeps the function and drops only this driver claim");

	rollback = winusb_claim_rollback(false, false);
	expect(rollback.free_interface && !rollback.release_driver_claim,
		"fresh claim without a driver claim still frees the function");

	/* Sibling still open: freeing the failed interface must not look idle. */
	expect(winusb_root_stays_open(true, true, true),
		"a sibling keeps the parent after the failed interface is freed");
}

static void test_endpoint_table(void)
{
	uint8_t original[2] = {0x81, 0x01};
	uint8_t replacement[1] = {0x82};
	uint8_t *slot;
	uint8_t *previous = NULL;
	int8_t nb = 2;
	int8_t previous_nb = -1;
	uint8_t *unchanged;

	slot = (uint8_t *)malloc(2);
	expect(slot != NULL, "allocate original table");
	if (slot == NULL)
		return;
	memcpy(slot, original, 2);
	unchanged = slot;

	expect(winusb_endpoint_table_replace(&slot, &nb, &previous, &previous_nb, NULL, 1) == -1,
		"missing source does not replace");
	expect(slot == unchanged, "failed replace keeps the pointer");
	expect(slot[0] == 0x81 && slot[1] == 0x01, "failed replace keeps the bytes");
	expect(nb == 2, "failed replace keeps the length");

	expect(winusb_endpoint_table_replace(&slot, &nb, &previous, &previous_nb, replacement, 1) == 0,
		"replace allocates the new table");
	expect(slot != previous, "new table is a different buffer");
	expect(previous[0] == 0x81 && previous[1] == 0x01, "old table is still intact");
	expect(slot[0] == 0x82 && nb == 1, "new table is installed");

	winusb_endpoint_table_abort(&slot, &nb, previous, previous_nb);
	expect(slot == previous, "abort restores the old table");
	expect(slot[0] == 0x81 && slot[1] == 0x01 && nb == 2, "abort restores the old bytes");

	expect(winusb_endpoint_table_replace(&slot, &nb, &previous, &previous_nb, replacement, 1) == 0,
		"replace again");
	winusb_endpoint_table_commit(previous);
	expect(slot[0] == 0x82 && nb == 1, "commit keeps the new table");
	free(slot);

	slot = NULL;
	nb = 0;
	expect(winusb_endpoint_table_replace(&slot, &nb, &previous, &previous_nb, NULL, 0) == 0,
		"empty interface installs an empty table");
	expect(slot == NULL && nb == 0, "empty table has no buffer");
	winusb_endpoint_table_commit(previous);
}

struct endpoint_map {
	uint8_t address;
	int iface;
	int calls;
};

static int lookup_endpoint(void *ctx, uint8_t endpoint)
{
	struct endpoint_map *map = (struct endpoint_map *)ctx;

	map->calls++;
	if (endpoint == map->address)
		return map->iface;
	return -1;
}

/* What composite_submit_control_transfer does once the target is known. */
static int dispatch_targeted(struct winusb_ctrl_select_result sel, int *used_iface, int backend_status)
{
	if (!winusb_ctrl_is_targeted(sel.kind)) {
		*used_iface = 0; /* scan falls back to the first interface */
		return 0;
	}
	if (sel.kind == WINUSB_CTRL_NOT_FOUND)
		return -5;
	*used_iface = sel.interface_number;
	return backend_status; /* no second backend */
}

static void test_control_routing(void)
{
	struct endpoint_map map;
	struct winusb_ctrl_select_result sel;
	int used = -1;

	memset(&map, 0, sizeof(map));
	map.address = 0x82;
	map.iface = 1;

	sel = winusb_ctrl_select_interface(0x80, 0, lookup_endpoint, &map);
	expect(sel.kind == WINUSB_CTRL_ANY && !winusb_ctrl_is_targeted(sel.kind),
		"device recipient may scan");
	expect(map.calls == 0, "device recipient does not look up an endpoint");

	sel = winusb_ctrl_select_interface(0x81, 1, lookup_endpoint, &map);
	expect(sel.kind == WINUSB_CTRL_EXACT && sel.interface_number == 1,
		"interface recipient keeps wIndex");
	expect(map.calls == 0, "interface recipient does not look up an endpoint");

	sel = winusb_ctrl_select_interface(0x82, 0x0082, lookup_endpoint, &map);
	expect(sel.kind == WINUSB_CTRL_EXACT && sel.interface_number == 1,
		"endpoint 0x82 selects interface 1");
	expect(map.calls == 1, "endpoint recipient looks up once");

	used = -1;
	expect(dispatch_targeted(sel, &used, -7) == -7, "targeted failure is returned");
	expect(used == 1, "targeted failure does not fall back to interface 0");

	map.calls = 0;
	sel = winusb_ctrl_select_interface(0x82, 0x0083, lookup_endpoint, &map);
	expect(sel.kind == WINUSB_CTRL_NOT_FOUND, "unknown endpoint is not scanned");
	used = 99;
	expect(dispatch_targeted(sel, &used, 0) == -5, "missing endpoint returns not found");
	expect(used == 99, "missing endpoint does not select an interface");

	sel = winusb_ctrl_select_interface(0x80, 0, lookup_endpoint, &map);
	used = -1;
	expect(dispatch_targeted(sel, &used, 0) == 0 && used == 0,
		"device recipient still scans");
}

int main(void)
{
	test_acquire_rules();
	test_overlapping_transfers();
	test_single_transfer_closes();
	test_submit_failure_releases();
	test_claimed_interface_is_not_acquired();
	test_parent_only_survives_child_release();
	test_device_recipient_joins_open_interface();
	test_root_stays_open();
	test_claim_rollback();
	test_endpoint_table();
	test_control_routing();

	if (failures != 0) {
		fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	printf("winusb_lazy: ok\n");
	return 0;
}
