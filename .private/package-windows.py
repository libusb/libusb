"""Assemble the Windows archive from this workflow run's release builds."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


ARTIFACTS = Path("build/artifacts")
EXAMPLES = ("dpfp", "dpfp_threaded", "fxload", "hotplugtest", "listdevs",
	"sam3u_benchmark", "testlibusb", "xusb")
MACHINES = {"Win32": 0x014c, "x64": 0x8664, "ARM64": 0xaa64}


def package_version():
	ref = os.environ["GITHUB_REF"]
	if not ref.startswith("refs/tags/v"):
		return "snapshot-" + os.environ["GITHUB_SHA"][:12]

	header = Path("libusb/version.h").read_text()
	fields = dict(re.findall(r'^#define LIBUSB_(MAJOR|MINOR|MICRO|RC) (\S+)', header, re.M))
	version = ".".join(fields[key] for key in ("MAJOR", "MINOR", "MICRO"))
	version += fields["RC"].strip('"')
	if ref != "refs/tags/v" + version or not re.fullmatch(r"\d+\.\d+\.\d+(-rc\d+)?", version):
		raise ValueError(f"{ref} does not match libusb/version.h ({version})")
	return version


def copy(source, destination, architecture=None):
	if not source.stat().st_size:
		raise ValueError(f"Empty package input: {source}")
	if architecture:
		# The PE header starts at the offset stored at 0x3c in the DOS header.
		with source.open("rb") as binary:
			binary.seek(0x3c)
			binary.seek(int.from_bytes(binary.read(4), "little"))
			if binary.read(6) != b"PE\0\0" + MACHINES[architecture].to_bytes(2, "little"):
				raise ValueError(f"Expected a {architecture} binary: {source}")
	destination.parent.mkdir(parents=True, exist_ok=True)
	shutil.copyfile(source, destination)


def stage(root):
	copy(Path("COPYING"), root / "COPYING")
	copy(Path(".private/wbs.txt"), root / "README.txt")
	copy(Path("libusb/libusb.h"), root / "include/libusb.h")
	copy(Path("libusb/libusb-1.0.def"), root / "libusb-1.0.def")
	for source in Path("examples").glob("*.[ch]"):
		copy(source, root / "examples" / source.name)

	# The artifact prefix identifies the runner image, not the Visual Studio release.
	for runner, vs in (("2022", "VS2022"), ("2025", "VS2026")):
		for arch, folder in (("Win32", "MS32"), ("x64", "MS64"), ("ARM64", "ARM64")):
			for config, suffix in (("Release", ""), ("Release-Hotplug", "-hotplug")):
				src = ARTIFACTS / f"build-windows-{runner}-{config}-{arch}"
				dest = root / vs / (folder + suffix)
				copy(src / "dll/libusb-1.0.dll", dest / "dll/libusb-1.0.dll", arch)
				for ext in ("lib", "pdb", "exp"):
					name = f"libusb-1.0.{ext}"
					copy(src / "dll" / name, dest / "dll" / name)
				for ext in ("lib", "pdb"):
					name = f"libusb-1.0.{ext}"
					copy(src / "lib" / name, dest / "static" / name)
				for example in EXAMPLES:
					name = example + ".exe"
					copy(src / name, dest / "examples" / name, arch)

	for artifact, folder, arch in (
		("libusb-MinGW-Win32", "MinGW32", "Win32"),
		("libusb-MinGW-x64", "MinGW64", "x64"),
		("libusb-UCRT64", "UCRT64", "x64"),
		("libusb-CLANG64", "CLANG64", "x64"),
		("build-msys2-clang64-aarch64", "CLANGARM64", "ARM64"),
	):
		src = ARTIFACTS / artifact
		# The ARM64 job uploads the three files directly, without make install.
		bin_dir, lib_dir = (src, src) if arch == "ARM64" else (src / "bin", src / "lib")
		copy(bin_dir / "libusb-1.0.dll", root / folder / "dll/libusb-1.0.dll", arch)
		for name in ("libusb-1.0.a", "libusb-1.0.dll.a"):
			copy(lib_dir / name, root / folder / "static" / name)


def main():
	archive = Path("build", f"libusb-{package_version()}.7z").resolve()
	if archive.exists():
		raise FileExistsError(archive)
	with tempfile.TemporaryDirectory() as directory:
		stage(Path(directory))
		subprocess.run(["7z", "a", archive, "."], cwd=directory, check=True)
		subprocess.run(["7z", "t", archive], check=True)


if __name__ == "__main__":
	main()
