# Third-party notices

- `src/account.cairo`: from OpenZeppelin Contracts for Cairo
  (https://github.com/OpenZeppelin/cairo-contracts, commit
  `37b0ce066755a68ee7af44bccb746d02cb0da8a9`, tag `v4.1.0-rc.0`,
  `packages/presets/src/falcon_512_shake_account.cairo`), with another verifier.
- `src/verifier.cairo`: `check_relation` and `center_and_square` adapted from S2morrow
  (https://github.com/feltroidprime/s2morrow, commit `4eff9ab9f5a4eb3d65ea0570dc53813bf9acb12b`,
  `packages/falcon/src/falcon.cairo`, function `verify_with_msg_point`).

Both under the MIT License:

```text
Copyright (c) 2021-2026 Zeppelin Group Ltd
Copyright (c) 2025 StarkWare Industries Ltd.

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
