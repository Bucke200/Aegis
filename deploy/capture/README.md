# Capture egress and sandboxing

The browser is not an HTTP client and never uses `SafeFetcher`. Its egress is
enforced at the network layer: the capture container sits on `capture_net`
(`internal: true`) whose only route out is the Squid `egress-proxy`;
Playwright launches with `proxy=capture_egress_proxy`; Squid resolves DNS
itself at connect time and denies the D-08 ranges, which covers DNS
rebinding. `SafeFetcher` is used only for non-render fetches (item media and
the account avatar) and in Compose those fetches pass
`proxy=capture_egress_proxy`, because `capture_net` has no direct egress;
their SSRF checks still run first and Squid independently enforces D-08,
closing the proxy-mode rebinding gap. An empty `capture_egress_proxy` setting
means direct pinned fetching and no browser proxy, for tests and local runs.

Seccomp profile source: Playwright's Docker guidance profile
(`utils/docker/seccomp_profile.json` in microsoft/playwright), upstream
commit `ae935a43d9e376e4759548f6b3c6905c7b282333`, stored verbatim as
`seccomp.json` beside this README. Chromium runs non-root with its sandbox
on; no `--no-sandbox` flag is used. Login-walled pages fail through the
normal capture failure path (`failed` after bounded retries); no platform
credentials or login flows are used by the capture service in the MVP.
