# Third-party licenses

harden-runner-ng is licensed under the Apache License, Version 2.0 (see
`LICENSE`). It includes or derives from the following third-party works.

## step-security/harden-runner (Apache-2.0)

Fork base imported at v2.7.0 (commit `be3c8b5`). The `LICENSE` file is retained
verbatim; modified source files carry a modification notice. All StepSecurity
SaaS, telemetry and closed-source agent code has been removed.

## ironsh/iron-proxy-action (MIT)

The iron-proxy release verification flow (signed `checksums.txt`, GPG key,
SHA-256 check), the ephemeral CA generation, the DNS/iptables lockdown approach
and the summary roll-up shape were ported from
https://github.com/ironsh/iron-proxy-action.

```
MIT License

Copyright (c) 2026 Ironwire Systems LLC

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## iron-proxy (Apache-2.0)

The action downloads the iron-proxy binary at runtime from
https://github.com/ironsh/iron-proxy releases. iron-proxy is Copyright
Ironwire Systems LLC and licensed under the Apache License, Version 2.0. The
GPG public key embedded in `src/iron-proxy-signing-key.ts` is copied from
`ironsh/iron-proxy-action`.

## GitHub Actions native egress firewall schema

The `.github/egress-firewall.yaml` policy schema follows the public
documentation of
https://github.com/github-early-access/actions-native-egress-firewall (no code
was copied from that repository).
