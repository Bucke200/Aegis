# Capture egress and sandboxing

The browser is not an HTTP client and never uses `SafeFetcher`. Its egress is
enforced at the network layer: the capture container sits on `capture_net`
(`internal: true`, fixed subnet `172.28.0.0/16` in Compose `ipam`) whose only
route out is the Squid `egress-proxy`; Playwright launches with
`proxy=capture_egress_proxy`; Squid resolves DNS itself at connect time and
denies the D-08 ranges, which covers DNS rebinding. Squid also denies the
cache manager and only accepts proxy clients from the `capture_net` subnet.
`SafeFetcher` is used only for non-render fetches (item media and the account
avatar) and in Compose those fetches pass `proxy=capture_egress_proxy`,
because `capture_net` has no direct egress; their SSRF checks still run first
and Squid independently enforces D-08, closing the proxy-mode rebinding gap.
An empty `capture_egress_proxy` setting means direct egress, and capture
startup refuses it (fail-closed in every environment) unless
`capture_allow_direct_egress` is explicitly set, in which case a loud warning
is logged. The browser takes the screenshot first, then probes the HTML
length: HTML larger than `capture_html_max_bytes` (default 10000000) is not
read (`page.content()` is never called) and the result carries the screenshot
only, flagged as oversized. That probe is only a best-effort early rejection
(page script can shadow `outerHTML`); the authoritative cap is enforced when
the capture collects artifacts, where oversized HTML is skipped with an
`html_too_large` partial note and the screenshot is retained.

Seccomp profile source: Playwright's Docker guidance profile
(`utils/docker/seccomp_profile.json` in microsoft/playwright), upstream
commit `ae935a43d9e376e4759548f6b3c6905c7b282333`, stored verbatim as
`seccomp.json` beside this README. Chromium is launched with Playwright's
`chromium_sandbox=True`, so the Playwright driver does not add the
sandbox-disabled launch flag, and runs non-root. Login-walled pages fail
through the normal capture failure path (`failed` after bounded retries); no
platform credentials or login flows are used by the capture service in the
MVP.
