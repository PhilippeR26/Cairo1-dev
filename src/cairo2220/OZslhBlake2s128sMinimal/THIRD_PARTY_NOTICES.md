# Third-party notices

- `src/account.cairo`, `src/account_component.cairo`, `src/signature_verifier.cairo`: from
  OpenZeppelin Contracts for Cairo (https://github.com/OpenZeppelin/cairo-contracts, commit
  `37b0ce066755a68ee7af44bccb746d02cb0da8a9`, tag `v4.1.0-rc.0`), renamed.
- `src/verifier.cairo`: https://github.com/starknet-innovation/bramble, commit
  `18fe190ef13b22e287363ffc1c9a18c5cc75e4ef`,
  `research/pq-accounts/crates/slh_dsa_blake2s_128s/src/lib.cairo`, optimized, then adapted to the
  scheme of https://github.com/starkware-libs/starknet-l1, commit
  `3de81e730c7a78e5ec18a605cc8b45ff1ed952b2` (Apache-2.0; no code copied).

The OpenZeppelin and Bramble code is under the MIT License:

```text
Copyright (c) 2021-2026 Zeppelin Group Ltd
Copyright (c) 2026 OpenZeppelin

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
