---
name: code-review
description: Review libusb changes and assess merge readiness. Check intended usage, API and ABI compatibility, backend consistency, and PR scope on initial and follow-up reviews.
---

# Review libusb changes

## Establish the scope

Read the original request, first revision, and relevant discussion. State
the intended result and what must stay unchanged. Respect later maintainer
decisions. An earlier review suggestion does not expand the scope.

Compare the full PR with its merge base. On follow-up, also compare the
last reviewed revision with the current one. Exclude unrelated upstream
changes. Distinguish a new regression from a missed finding in an earlier
revision and a defect already present on the base.

## Check intended use

- Show the application calls or build steps that trigger the problem.
  Apply the API, ABI, and build rules in `AGENTS.md`.
- Check `libusb/libusb.h` and the Doxygen in `libusb/*.c` for preconditions,
  guarantees, and exceptions. For example, `LIBUSB_HOTPLUG_ENUMERATE`
  permits duplicate arrivals.
- Check examples, tests, and common usage. Distinguish established practice
  from an API guarantee. Missing documentation alone proves neither
  support nor misuse.
- Trace the call through the core and the backend contract in
  `libusb/libusbi.h`. Check ownership through failure, cancellation, and
  completion. Compare caller-visible behavior with equivalent paths in
  Linux, macOS, or another relevant backend. Allow for OS differences.

## Decide what must change

Request changes if the PR fails its agreed purpose or introduces, exposes,
or worsens a concrete failure under intended use. Show the causal link.
An old defect can qualify if the PR makes it reachable.

Keep unrelated defects and optional improvements separate. For an unproven
concern, identify the check that would settle it. Do not block on speculation.

Check the proposed fix separately. Can it meet the original goal while
preserving existing interfaces and behavior outside that goal? If an
incidental change causes a regression, consider dropping it first.
Explain why any broader change is necessary.

For example, when WinUSB opens handles on demand, a pending control
transfer must retain its handle. This alone does not require changing
request routing or backend callbacks, or making `libusb_release_interface()`
wait for all transfers.

## Verify and report

Where practical, test the same case on the base and the current revision.
Check the fix against the failure and a valid case that must still work.
Distinguish code analysis, simulated tests, CI, and hardware results.

Recheck open findings against the latest code and replies. Check fixes
for regressions. Correct or withdraw unsupported requests. Reopen settled
points only with new evidence.

Give the verdict and reviewed revision first. Separate code blockers from
pending CI and approvals. For each blocker, cite the line and supporting
contract or usage evidence. Give the trigger, expected and actual results,
and smallest sufficient fix. Suggest code inline when safe to apply.

Report in chat by default. Take only authorized GitHub actions. If asked
to post findings and there are none, say so in chat. Before posting, check
the PR tip and reuse existing threads. Resolve only verified fixes. Use a
formal change request or approval only when authorized.
