/* -*- Mode: C; indent-tabs-mode:t ; c-basic-offset:4 -*- */
/*
 * Ownership decisions shared by the Windows WinUSB backend.
 *
 * The backend calls these directly. tests/winusb_lazy.c runs the same
 * functions through submission, completion, claim rollback, and control
 * routing, without a Windows device.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#ifndef LIBUSB_WINUSB_IFACE_REF_H
#define LIBUSB_WINUSB_IFACE_REF_H

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

/*
 * A control transfer must hold its own automatic use when it just opened the
 * interface, when the interface is a parent kept only for its children, or
 * when another automatic transfer already holds it. The remaining case is an
 * explicit claim: the interface is open, it is not parent_only, and the
 * automatic count is zero because claim cleared it. Completion of a transfer
 * that did not acquire a use must not deinitialize that claim.
 */
static inline bool winusb_auto_should_acquire(bool opened_now, bool parent_only, int auto_users)
{
	if (opened_now || parent_only || (auto_users > 0))
		return true;
	return false;
}

/*
 * Keep a function's file handle while a derived interface is open, or while
 * the root itself is a direct user (its WinUSB handle is open and parent_only
 * is clear). Otherwise the root is idle and its handles can be closed, which
 * includes a failed initialize that opened only the file.
 */
static inline bool winusb_root_stays_open(bool api_open, bool parent_only, bool any_child_open)
{
	if (any_child_open)
		return true;
	if (api_open && !parent_only)
		return true;
	return false;
}

/*
 * Endpoint setup failed after this attempt's driver claim.
 * held_before: the interface was already open for itself, not merely as a
 * parent_only root. An existing automatic user or sibling must be preserved.
 * driver_claim_taken: WinUsb_ClaimInterface succeeded in this attempt.
 */
struct winusb_claim_rollback {
	bool release_driver_claim;
	bool free_interface;
};

static inline struct winusb_claim_rollback winusb_claim_rollback(bool held_before, bool driver_claim_taken)
{
	struct winusb_claim_rollback rollback;

	rollback.release_driver_claim = driver_claim_taken;
	rollback.free_interface = !held_before;
	return rollback;
}

/* bmRequestType recipient, the low 5 bits. Same values as LIBUSB_RECIPIENT_*. */
#define WINUSB_CTRL_RECIPIENT_DEVICE		0x00u
#define WINUSB_CTRL_RECIPIENT_INTERFACE		0x01u
#define WINUSB_CTRL_RECIPIENT_ENDPOINT		0x02u

enum winusb_ctrl_select {
	WINUSB_CTRL_ANY = 0,		/* device or other: any interface may be used */
	WINUSB_CTRL_EXACT = 1,		/* one interface; do not try another backend */
	WINUSB_CTRL_NOT_FOUND = 2	/* targeted, but the interface cannot be resolved */
};

struct winusb_ctrl_select_result {
	enum winusb_ctrl_select kind;
	int interface_number;		/* valid when kind is WINUSB_CTRL_EXACT */
};

/*
 * endpoint_iface returns the interface that owns an endpoint address, or < 0.
 * It is called only for an endpoint recipient.
 */
static inline struct winusb_ctrl_select_result winusb_ctrl_select_interface(
	uint8_t bm_request_type, uint16_t w_index,
	int (*endpoint_iface)(void *ctx, uint8_t endpoint), void *ctx)
{
	struct winusb_ctrl_select_result result;
	uint8_t recipient = (uint8_t)(bm_request_type & 0x1fu);
	int iface;

	result.kind = WINUSB_CTRL_ANY;
	result.interface_number = -1;

	if (recipient == WINUSB_CTRL_RECIPIENT_INTERFACE) {
		result.kind = WINUSB_CTRL_EXACT;
		result.interface_number = (int)(w_index & 0xffu);
	} else if (recipient == WINUSB_CTRL_RECIPIENT_ENDPOINT) {
		iface = -1;
		if (endpoint_iface != NULL)
			iface = endpoint_iface(ctx, (uint8_t)(w_index & 0xffu));
		if (iface < 0)
			result.kind = WINUSB_CTRL_NOT_FOUND;
		else {
			result.kind = WINUSB_CTRL_EXACT;
			result.interface_number = iface;
		}
	}
	return result;
}

static inline bool winusb_ctrl_is_targeted(enum winusb_ctrl_select kind)
{
	return kind != WINUSB_CTRL_ANY;
}

/*
 * Install a new endpoint table without freeing the previous one first.
 * On success *previous is the old table (still valid) and *slot is the copy.
 * On failure *slot is unchanged. src_nb == 0 installs an empty table.
 * Returns 0, or -1 if the new table could not be allocated.
 */
static inline int winusb_endpoint_table_replace(uint8_t **slot, int8_t *nb,
	uint8_t **previous, int8_t *previous_nb, const uint8_t *src, int src_nb)
{
	uint8_t *copy = NULL;
	int i;

	if ((src_nb < 0) || (src_nb > 127) || ((src_nb > 0) && (src == NULL)) ||
			(slot == NULL) || (nb == NULL) || (previous == NULL) || (previous_nb == NULL))
		return -1;

	if (src_nb > 0) {
		copy = (uint8_t *)malloc((size_t)src_nb);
		if (copy == NULL)
			return -1;
		for (i = 0; i < src_nb; i++)
			copy[i] = src[i];
	}

	*previous = *slot;
	*previous_nb = *nb;
	*slot = copy;
	*nb = (int8_t)src_nb;
	return 0;
}

static inline void winusb_endpoint_table_commit(uint8_t *previous)
{
	free(previous);
}

static inline void winusb_endpoint_table_abort(uint8_t **slot, int8_t *nb,
	uint8_t *previous, int8_t previous_nb)
{
	free(*slot);
	*slot = previous;
	*nb = previous_nb;
}

#endif
