This directory contains private internal scripts used by the libusb
project maintainers.

Windows binary releases

The Windows workflow packages the MSVC and MSYS2 builds from the same
run. For a release, push a vX.Y.Z or vX.Y.Z-rcN tag that matches
libusb/version.h. Download libusb-<version>.7z from that tag's run.
Check, sign and publish the archive as part of the release.

To test the package, run the Windows workflow on a branch or open a
pull request. These builds produce libusb-snapshot-<commit>.7z.

To reproduce the layout locally, download the individual build artifacts
from one run into build/artifacts, one directory per artifact name.
Check out the same commit and run python .private/package-windows.py
with 7z on PATH. Set GITHUB_REF to the full Git ref and GITHUB_SHA to
the commit ID. The script requires a new output file in build/.
