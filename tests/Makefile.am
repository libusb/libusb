SUBDIRS =

if BUILD_FUZZERS
SUBDIRS += fuzz
endif

AM_CPPFLAGS = -I$(top_srcdir)/libusb
LDADD = ../libusb/libusb-1.0.la

if OS_HAIKU
# Haiku backend includes C++ objects and some toolchains do not ship
# static libstdc++. Keep tests dynamically linked to avoid static link failures.
test_static_link_flag =
else
test_static_link_flag = -static
endif

AM_LDFLAGS = $(test_static_link_flag)

stress_SOURCES = stress.c testlib.c
stress_mt_SOURCES = stress_mt.c
set_option_SOURCES = set_option.c testlib.c
init_context_SOURCES = init_context.c testlib.c
iad_SOURCES = iad.c
iad_LDADD =
macos_SOURCES = macos.c testlib.c
hotplug_rules_SOURCES = hotplug_rules.c testlib.c
testcore_SOURCES = testcore.c

stress_mt_CFLAGS = $(AM_CFLAGS) $(THREAD_CFLAGS)
stress_mt_LDADD = $(LDADD) $(THREAD_LIBS)
stress_mt_LDFLAGS = $(AM_LDFLAGS)

testcore_CFLAGS = $(AM_CFLAGS) $(THREAD_CFLAGS)
testcore_LDADD = $(LDADD) $(THREAD_LIBS)
testcore_LDFLAGS = $(AM_LDFLAGS)

if OS_EMSCRIPTEN
# On the Web you can't block the main thread as this blocks the event loop itself,
# causing deadlocks when trying to use async APIs like WebUSB.
# We use the PROXY_TO_PTHREAD Emscripten's feature to move the main app to a separate thread
# where it can block safely.
stress_mt_LDFLAGS += ${AM_LDFLAGS} -s PROXY_TO_PTHREAD -s EXIT_RUNTIME
testcore_LDFLAGS += ${AM_LDFLAGS} -s PROXY_TO_PTHREAD -s EXIT_RUNTIME
endif

noinst_HEADERS = libusb_testlib.h
noinst_PROGRAMS = stress stress_mt set_option init_context testcore
check_PROGRAMS = iad

# testcore is an intentionally long-running stress test. CI sets
# --enable-testcore on master and for explicitly labelled pull requests.
TESTS = stress stress_mt set_option init_context iad
if RUN_TESTCORE
TESTS += testcore
endif

if OS_DARWIN
noinst_PROGRAMS += macos
TESTS += macos
endif

if OS_WINDOWS
noinst_PROGRAMS += hotplug_rules
TESTS += hotplug_rules
endif

if BUILD_UMOCKDEV_TEST
# NOTE: We add libumockdev-preload.so so that we can run tests in-process
#       We also use -Wl,-lxxx as the compiler doesn't need it and libtool
#       would reorder the flags otherwise.
umockdev_CPPFLAGS = ${UMOCKDEV_CFLAGS} -I$(top_srcdir)/libusb
umockdev_LDFLAGS = -Wl,--push-state,--no-as-needed -Wl,-lumockdev-preload -Wl,--pop-state ${UMOCKDEV_LIBS}
umockdev_SOURCES = umockdev.c

noinst_PROGRAMS += umockdev
TESTS += umockdev
endif
