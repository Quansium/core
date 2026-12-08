# @quansium/core

Quansium Core compiled to WebAssembly, with a TypeScript wrapper. The package runs in browsers and in Node.js 22 or later, has no runtime dependencies and loads nothing from remote servers. It is in development and not yet published.

```ts
import { Core, ELYSIUM_TESTNET } from '@quansium/core';

const core = await Core.create();
const { handle, backupPhrase } = core.createSession();
const key = { chainId: ELYSIUM_TESTNET, accountIndex: 0, keyIndex: 0 };
const { commitment } = core.accountPublicKey(handle, key);
const vault = core.writeVault(handle, password);
core.closeSession(handle);
```

* `Core.create()` compiles and instantiates `core.wasm` of the package. It also takes the bytes of the module, a compiled module, a response or a URL.
* The methods are synchronous and run one at a time. Errors are thrown as `CoreError` with the numeric code of the Rust crates.
* Sessions keep the master secret inside the WebAssembly instance and are reached through handles, as set in [decision 0044](https://github.com/Quansium/docs/blob/main/decisions/0044-session-handles.md).
* Passwords and phrases are copied into the instance, and Core erases the copies after the call. JavaScript strings cannot be erased.
* The tests in `test/suite.mjs` run in Node.js with `npm test` and in Chromium, Firefox and WebKit with `npm run test:browsers`. They include the [test vectors](../vectors) of the repository.
* `node bench/criteria.mjs [samples] [output.json]` measures the success criteria of the [Core requirements](https://github.com/Quansium/docs/blob/main/requirements/core.md) in the three browsers: the 50th and 95th percentiles of hybrid signing and verification of user operations, and the size of the module with gzip and brotli. The results of the reference device are in [`timing/results`](../timing/results).

The design is described in the [design of Core](https://github.com/Quansium/docs/blob/main/architecture/core.md).
