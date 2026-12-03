/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* Test the Windows backend with real file handles and a mock WinUSB driver. */
#include <config.h>
#include <stdlib.h>

static int fail_endpoint_allocation;

static void *test_malloc(size_t size)
{
	if (fail_endpoint_allocation && size == 1) {
		fail_endpoint_allocation = 0;
		return NULL;
	}
	return malloc(size);
}

#define malloc(size) test_malloc(size)
#include "../libusb/os/windows_winusb.c"
#undef malloc

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "line %d: %s\n", __LINE__, #expr); exit(1); } } while (0)

static int root, child;
static unsigned int opens, frees;
static HANDLE last_control;
static DWORD control_error = ERROR_IO_PENDING;
static unsigned int rejected_controls;

static BOOL WINAPI mock_initialize(HANDLE file, PWINUSB_INTERFACE_HANDLE api)
{
	CHECK(HANDLE_VALID(file));
	opens++;
	*api = &root;
	return TRUE;
}

static BOOL WINAPI mock_associated(HANDLE parent, UCHAR index, PWINUSB_INTERFACE_HANDLE api)
{
	CHECK(parent == &root && index == 0);
	*api = &child;
	return TRUE;
}

static BOOL WINAPI mock_free(HANDLE api)
{
	CHECK(api == &root || api == &child);
	frees++;
	return TRUE;
}

static BOOL WINAPI mock_control(HANDLE api, WINUSB_SETUP_PACKET setup, PUCHAR buffer,
	ULONG length, PULONG transferred, LPOVERLAPPED overlapped)
{
	UNUSED(setup); UNUSED(buffer); UNUSED(length); UNUSED(transferred); UNUSED(overlapped);
	last_control = api;
	if (rejected_controls) {
		rejected_controls--;
		SetLastError(ERROR_GEN_FAILURE);
		return FALSE;
	}
	SetLastError(control_error);
	return FALSE;
}

static BOOL WINAPI mock_policy(HANDLE api, UCHAR endpoint, ULONG policy, ULONG length, PVOID value)
{
	UNUSED(api); UNUSED(endpoint); UNUSED(policy); UNUSED(length); UNUSED(value);
	return TRUE;
}

static UCHAR driver_altsetting;
static unsigned int resets;
static BOOL reset_result = TRUE;

static BOOL WINAPI mock_set_altsetting(HANDLE api, UCHAR altsetting)
{
	CHECK(api == &child);
	driver_altsetting = altsetting;
	return TRUE;
}

static BOOL WINAPI mock_reset(HANDLE api)
{
	CHECK(api == &root);
	resets++;
	return reset_result;
}

static struct usbi_transfer *control(struct libusb_device_handle *handle, uint8_t recipient, uint16_t index)
{
	struct libusb_transfer *transfer = libusb_alloc_transfer(0);
	unsigned char *buffer = calloc(1, LIBUSB_CONTROL_SETUP_SIZE + 2);
	CHECK(transfer && buffer);
	libusb_fill_control_setup(buffer, LIBUSB_ENDPOINT_IN | recipient, LIBUSB_REQUEST_GET_STATUS, 0, index, 2);
	libusb_fill_control_transfer(transfer, handle, buffer, NULL, NULL, 0);
	transfer->flags = LIBUSB_TRANSFER_FREE_BUFFER;
	return usbi_libusb_transfer_to_usbi_transfer(transfer);
}

static void finish(struct usbi_transfer *transfer)
{
	winusb_clear_transfer_priv(transfer);
	libusb_free_transfer(usbi_transfer_to_libusb_transfer(transfer));
}

int main(void)
{
	unsigned char config[] = {
		9, LIBUSB_DT_CONFIG, 43, 0, 3, 1, 0, 0x80, 50,
		9, LIBUSB_DT_INTERFACE, 0, 0, 0, 0xff, 0, 0, 0,
		9, LIBUSB_DT_INTERFACE, 1, 0, 0, 0xff, 0, 0, 0,
		9, LIBUSB_DT_INTERFACE, 2, 0, 1, 0xff, 0, 0, 0,
		7, LIBUSB_DT_ENDPOINT, 0x82, LIBUSB_TRANSFER_TYPE_BULK, 64, 0, 0,
		9, LIBUSB_DT_INTERFACE, 2, 1, 1, 0xff, 0, 0, 0,
		7, LIBUSB_DT_ENDPOINT, 0x83, LIBUSB_TRANSFER_TYPE_BULK, 64, 0, 0
	};
	PUSB_CONFIGURATION_DESCRIPTOR descriptor = (PUSB_CONFIGURATION_DESCRIPTOR)config;
	char dir[MAX_PATH], busy[MAX_PATH], available[MAX_PATH];
	struct libusb_context *ctx = calloc(1, PTR_ALIGN(sizeof(*ctx)) + sizeof(struct windows_context_priv));
	struct libusb_device *dev = calloc(1, PTR_ALIGN(sizeof(*dev)) + sizeof(struct winusb_device_priv));
	size_t handle_size = PTR_ALIGN(sizeof(struct libusb_device_handle)) + sizeof(struct windows_device_handle_priv);
	struct libusb_device_handle *handle = calloc(1, handle_size + 128);
	struct windows_context_priv *context;
	struct winusb_device_priv *priv;
	struct usbi_transfer *first, *second;
	HANDLE owner, handoff;
	unsigned int freed_before;
	int i;

	CHECK(ctx && dev && handle);
	memset((unsigned char *)handle + handle_size, 0xa5, 128);
	context = usbi_get_context_priv(ctx);
	context->backend = &winusb_backend;
	context->completion_port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
	CHECK(context->completion_port);
	dev->ctx = ctx;
	dev->device_descriptor.bNumConfigurations = 1;
	usbi_atomic_store(&dev->attached, 1);
	handle->dev = dev;
	usbi_mutex_init(&handle->lock);
	list_init(&((struct windows_device_handle_priv *)usbi_get_device_handle_priv(handle))->active_transfers);
	priv = winusb_device_priv_init(dev);
	priv->apib = &usb_api_backend[USB_API_COMPOSITE];
	priv->active_config = 1;
	priv->config_descriptor = &descriptor;
	for (i = 0; i < 3; i++) {
		priv->usb_interface[i].apib = &usb_api_backend[USB_API_WINUSBX];
		priv->usb_interface[i].sub_api = SUB_API_WINUSB;
		if (i > 0) {
			priv->usb_interface[i].first_associated_interface = 1;
			priv->usb_interface[i].num_associated_interfaces = 2;
		}
	}
	WinUSBX[SUB_API_WINUSB].hDll = (HMODULE)&root;
	WinUSBX[SUB_API_WINUSB].Initialize = mock_initialize;
	WinUSBX[SUB_API_WINUSB].GetAssociatedInterface = mock_associated;
	WinUSBX[SUB_API_WINUSB].Free = mock_free;
	WinUSBX[SUB_API_WINUSB].ControlTransfer = mock_control;
	WinUSBX[SUB_API_WINUSB].SetPipePolicy = mock_policy;

	CHECK(GetTempPathA(sizeof(dir), dir) > 0);
	CHECK(GetTempFileNameA(dir, "usb", 0, busy));
	CHECK(GetTempFileNameA(dir, "usb", 0, available));
	priv->usb_interface[0].path = busy;
	priv->usb_interface[1].path = available;
	owner = CreateFileA(busy, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
	CHECK(HANDLE_VALID(owner));
	CHECK(winusb_open(handle) == LIBUSB_SUCCESS && opens == 0);
	CHECK(libusb_claim_interface(handle, 0) == LIBUSB_ERROR_BUSY);

	// Device control on a free function, then an independent explicit claim and release.
	first = control(handle, LIBUSB_RECIPIENT_DEVICE, 0);
	CHECK(winusb_submit_transfer(first) == LIBUSB_SUCCESS && last_control == &root);
	priv->active_config = 0;
	CHECK(libusb_claim_interface(handle, 1) == LIBUSB_ERROR_NOT_FOUND && frees == 0);
	priv->active_config = 1;
	CHECK(libusb_claim_interface(handle, 1) == LIBUSB_SUCCESS);
	CHECK(libusb_release_interface(handle, 1) == LIBUSB_SUCCESS);
	second = control(handle, LIBUSB_RECIPIENT_ENDPOINT, 0);
	CHECK(winusb_submit_transfer(second) == LIBUSB_SUCCESS && last_control == &root);
	finish(first);
	CHECK(opens == 1 && frees == 0);
	finish(second);
	CHECK(frees == 1);
	handoff = CreateFileA(available, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
	CHECK(HANDLE_VALID(handoff));
	CloseHandle(handoff);

	// Original routing targets an open child for interface requests, and
	// selects the first open interface for endpoint requests.
	CHECK(libusb_claim_interface(handle, 2) == LIBUSB_SUCCESS);
	first = control(handle, LIBUSB_RECIPIENT_INTERFACE, 2);
	CHECK(winusb_submit_transfer(first) == LIBUSB_SUCCESS && last_control == &child);
	second = control(handle, LIBUSB_RECIPIENT_ENDPOINT, 0x82);
	CHECK(winusb_submit_transfer(second) == LIBUSB_SUCCESS && last_control == &root);
	CHECK(libusb_claim_interface(handle, 1) == LIBUSB_SUCCESS);
	CHECK(libusb_release_interface(handle, 2) == LIBUSB_SUCCESS);
	finish(first);
	finish(second);
	CHECK(opens == 2 && frees == 2);
	CHECK(libusb_release_interface(handle, 1) == LIBUSB_SUCCESS && frees == 3);

	// The normal submission error path releases all failed attempts.
	control_error = ERROR_GEN_FAILURE;
	first = control(handle, LIBUSB_RECIPIENT_INTERFACE, 2);
	CHECK(usbi_backend.submit_transfer(first) == LIBUSB_ERROR_IO);
	libusb_free_transfer(usbi_transfer_to_libusb_transfer(first));
	CHECK(get_winusb_device_handle_priv(handle)->interface_handle[1].users == 0);
	control_error = ERROR_IO_PENDING;
	rejected_controls = 1;
	freed_before = frees;
	first = control(handle, LIBUSB_RECIPIENT_INTERFACE, 1);
	CHECK(winusb_submit_transfer(first) == LIBUSB_SUCCESS && rejected_controls == 0);
	CHECK(frees == freed_before + 1);
	finish(first);
	CHECK(frees == freed_before + 2);

	// Unknown targets retain the original fallback to an available interface.
	for (i = USB_MAXINTERFACES; i <= 40; i += 8) {
		config[29] = (unsigned char)i;
		first = control(handle, LIBUSB_RECIPIENT_ENDPOINT, 0x82);
		CHECK(winusb_submit_transfer(first) == LIBUSB_SUCCESS && last_control == &root);
		finish(first);
	}
	config[29] = 2;
	first = control(handle, LIBUSB_REQUEST_TYPE_VENDOR | LIBUSB_RECIPIENT_INTERFACE, 5);
	CHECK(winusb_submit_transfer(first) == LIBUSB_SUCCESS && last_control == &root);
	finish(first);
	first = control(handle, LIBUSB_RECIPIENT_INTERFACE, 5);
	CHECK(winusb_submit_transfer(first) == LIBUSB_SUCCESS && last_control == &root);
	finish(first);

	// A high interface with an IN endpoint must not write outside the handle.
	config[29] = USB_MAXINTERFACES - 1;
	priv->usb_interface[USB_MAXINTERFACES - 1].apib = &usb_api_backend[USB_API_WINUSBX];
	priv->usb_interface[USB_MAXINTERFACES - 1].sub_api = SUB_API_WINUSB;
	priv->usb_interface[USB_MAXINTERFACES - 1].path = available;
	CHECK(libusb_claim_interface(handle, USB_MAXINTERFACES - 1) == LIBUSB_SUCCESS);
	for (i = 0; i < 128; i++)
		CHECK(((unsigned char *)handle)[handle_size + i] == 0xa5);
	CHECK(libusb_release_interface(handle, USB_MAXINTERFACES - 1) == LIBUSB_SUCCESS);
	config[29] = 2;
	priv->usb_interface[USB_MAXINTERFACES - 1].path = NULL;

	// Call the restored initialization callbacks directly, then hand off the file.
	CHECK(winusb_backend.initialize_interface(handle, 1) == LIBUSB_SUCCESS);
	CHECK(winusb_backend.deinitialize_interface(handle, 1) == LIBUSB_SUCCESS);
	handoff = CreateFileA(available, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
	CHECK(HANDLE_VALID(handoff));
	CloseHandle(handoff);

	// Publish alternate setting 1, then fail its one-byte endpoint allocation.
	config[2] = sizeof(config);
	WinUSBX[SUB_API_WINUSB].SetCurrentAlternateSetting = mock_set_altsetting;
	CHECK(libusb_claim_interface(handle, 2) == LIBUSB_SUCCESS);
	CHECK(interface_by_endpoint(priv, get_winusb_device_handle_priv(handle), 0x82) == 2);
	fail_endpoint_allocation = 1;
	CHECK(libusb_set_interface_alt_setting(handle, 2, 1) == LIBUSB_ERROR_NO_MEM);
	CHECK(!fail_endpoint_allocation && driver_altsetting == 1);
	CHECK(interface_by_endpoint(priv, get_winusb_device_handle_priv(handle), 0x82) < 0);
	CHECK(libusb_set_interface_alt_setting(handle, 2, 1) == LIBUSB_SUCCESS);
	CHECK(interface_by_endpoint(priv, get_winusb_device_handle_priv(handle), 0x83) == 2);
	CHECK(libusb_release_interface(handle, 2) == LIBUSB_SUCCESS);

	// A reset after releasing the child must reopen and release a libusbK root.
	WinUSBX[SUB_API_LIBUSBK] = WinUSBX[SUB_API_WINUSB];
	WinUSBX[SUB_API_LIBUSBK].ResetDevice = mock_reset;
	WinUSBX[SUB_API_LIBUSB0] = WinUSBX[SUB_API_LIBUSBK];
	priv->usb_interface[0].sub_api = SUB_API_LIBUSB0;
	priv->usb_interface[1].sub_api = priv->usb_interface[2].sub_api = SUB_API_LIBUSBK;
	CHECK(libusb_claim_interface(handle, 2) == LIBUSB_SUCCESS);
	CHECK(libusb_release_interface(handle, 2) == LIBUSB_SUCCESS);
	freed_before = frees;
	CHECK(libusb_reset_device(handle) == LIBUSB_SUCCESS && resets == 1);
	CHECK(frees == freed_before + 1);
	reset_result = FALSE;
	CHECK(libusb_reset_device(handle) == LIBUSB_ERROR_IO && resets == 2);
	handoff = CreateFileA(available, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
	CHECK(HANDLE_VALID(handoff));
	CHECK(libusb_reset_device(handle) == LIBUSB_ERROR_BUSY && resets == 2);
	CloseHandle(handoff);
	reset_result = TRUE;
	CHECK(libusb_claim_interface(handle, 1) == LIBUSB_SUCCESS);
	freed_before = frees;
	CHECK(libusb_reset_device(handle) == LIBUSB_SUCCESS && resets == 3 && frees == freed_before);
	CHECK(libusb_release_interface(handle, 1) == LIBUSB_SUCCESS && frees == freed_before + 1);

	freed_before = frees;
	CHECK(libusb_claim_interface(handle, 2) == LIBUSB_SUCCESS);
	winusb_close(handle);
	CHECK(frees == freed_before + 2);
	CHECK(DeleteFileA(available));
	CloseHandle(owner);
	CHECK(DeleteFileA(busy));
	free(priv->usb_interface[1].endpoint);
	free(priv->usb_interface[2].endpoint);
	free(priv->usb_interface[USB_MAXINTERFACES - 1].endpoint);
	usbi_mutex_destroy(&priv->interface_lock);
	usbi_mutex_destroy(&handle->lock);
	CloseHandle(context->completion_port);
	free(handle);
	free(dev);
	free(ctx);
	return 0;
}
