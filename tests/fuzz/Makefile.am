# Fuzz targets for OSS-Fuzz.
#
# The parent Makefile.am adds this directory to SUBDIRS only if configure was
# given --enable-fuzzers. A fuzz target has to link against a fuzzing engine,
# which a normal build does not have, so the default is off.
#
#   ./configure --enable-fuzzers
#   make
#
# LIB_FUZZING_ENGINE comes from the environment and names the engine to link.

AM_CPPFLAGS = -I$(top_srcdir)/libusb

noinst_PROGRAMS = \
	fuzz_bos_descriptor \
	fuzz_control_setup \
	fuzz_descriptor_parsers \
	fuzz_usbfs_descriptors

fuzz_descriptor_parsers_SOURCES = fuzz_descriptor_parsers.c
fuzz_descriptor_parsers_LDADD = $(LIB_FUZZING_ENGINE)

fuzz_bos_descriptor_SOURCES = fuzz_bos_descriptor.c
fuzz_bos_descriptor_LDADD = $(top_builddir)/libusb/libusb-1.0.la $(LIB_FUZZING_ENGINE)

fuzz_control_setup_SOURCES = fuzz_control_setup.c
fuzz_control_setup_LDADD = $(top_builddir)/libusb/libusb-1.0.la $(LIB_FUZZING_ENGINE)

fuzz_usbfs_descriptors_SOURCES = fuzz_usbfs_descriptors.c
fuzz_usbfs_descriptors_LDADD = $(top_builddir)/libusb/libusb-1.0.la $(LIB_FUZZING_ENGINE)

# Every target here is C, but a fuzzing engine is a C++ archive, so the C++
# linker has to be used. Naming a C++ source that is never compiled is the
# automake way to select it.
nodist_EXTRA_fuzz_bos_descriptor_SOURCES = dummy.cxx
nodist_EXTRA_fuzz_control_setup_SOURCES = dummy.cxx
nodist_EXTRA_fuzz_descriptor_parsers_SOURCES = dummy.cxx
nodist_EXTRA_fuzz_usbfs_descriptors_SOURCES = dummy.cxx

# Seed inputs are data, not build inputs, so EXTRA_DIST is what puts them in a
# release archive. `make dist` recurses into this directory through
# DIST_SUBDIRS even when --enable-fuzzers was not given, so the seeds ship
# either way.
EXTRA_DIST = \
	corpus/bos/min.bos \
	corpus/descriptor_parsers/min_valid_config.bin \
	corpus/descriptor_parsers/regression_bug_a_endpoint_null.bin \
	corpus/descriptor_parsers/regression_bug_b_iad_oob.bin \
	corpus/usbfs_descriptors/config-value-zero.bin \
	corpus/usbfs_descriptors/gap-bad-blength.bin \
	corpus/usbfs_descriptors/gap-between-configs.bin \
	corpus/usbfs_descriptors/nconf-huge.bin \
	corpus/usbfs_descriptors/one-config-usbfs.bin \
	corpus/usbfs_descriptors/oversize-total.bin \
	corpus/usbfs_descriptors/truncated-config.bin \
	corpus/usbfs_descriptors/two-configs.bin \
	corpus/usbfs_descriptors/wrong-type.bin \
	corpus/usbfs_descriptors/zero-configs.bin
