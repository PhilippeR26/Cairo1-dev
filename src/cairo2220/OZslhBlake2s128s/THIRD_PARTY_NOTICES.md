# Third-party notices

This package contains code copied from two projects, both under the MIT License. The header of each
copied file names its origin and lists the changes made here. A third project defines the signature
scheme; none of its code is copied.

## OpenZeppelin Contracts for Cairo

- Origin: https://github.com/OpenZeppelin/cairo-contracts, tag `v4.1.0-rc.0`, commit
  `37b0ce066755a68ee7af44bccb746d02cb0da8a9`.
- Files of this package that come from it:
  - `src/signature_verifier.cairo`, from `packages/account/src/falcon_512/verifier.cairo`;
  - `src/account_component.cairo`, from `packages/account/src/falcon_512/account.cairo`;
  - `src/account.cairo`, from `packages/presets/src/falcon_512_shake_account.cairo`.

```text
MIT License

Copyright (c) 2021-2026 Zeppelin Group Ltd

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

## Bramble

- Origin: https://github.com/starknet-innovation/bramble, pull request 1059 (an open draft), branch
  `docs/pq-slh-blake2s-research`, commit `18fe190ef13b22e287363ffc1c9a18c5cc75e4ef`, folder
  `research/pq-accounts/`.
- File of this package that derives from it: `src/verifier.cairo`, from
  `crates/slh_dsa_blake2s_128s/src/lib.cairo`, through the optimized copy of the OZslhdsaBlake2s
  package; its hashed blocks are changed for SLH-BLAKE2s-128s.

```text
MIT License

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

---

Third-party notices

Portions of this software (the NTT engine and parts of the Falcon-512 verifier) are
ported from s2morrow (https://github.com/feltroidprime/s2morrow and
https://github.com/starkware-bitcoin/s2morrow),
Copyright (c) 2025 StarkWare Industries Ltd., licensed under the MIT License.
```

## The scheme's source (not copied)

- Origin: https://github.com/starkware-libs/starknet-l1, commit
  `3de81e730c7a78e5ec18a605cc8b45ff1ed952b2`, crate `ledger_core`, under the Apache License 2.0.
- It defines the SLH-BLAKE2s-128s format that `src/verifier.cairo` checks. None of its code is
  copied into this package: `scripts/reference_signer/` fetches the crate as a Cargo dependency,
  pinned by that commit, and runs it unmodified to make the reference data.
