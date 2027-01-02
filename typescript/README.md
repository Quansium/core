# @quansium/core

Quansium Core compiled to WebAssembly, with a TypeScript wrapper. The package runs in browsers and in Node.js 22 or later, has no runtime dependencies and loads nothing from remote servers.

This is an experimental release. The code has not been audited and must not be used to protect assets. Interfaces can change in every release before 1.0.

Quansium is an independent project. It is not affiliated with, endorsed by or sponsored by Kinetiq or the Elysium network.

```ts
import { Core, ELYSIUM_TESTNET } from '@quansium/core';

const core = await Core.create();
const { handle, backupPhrase } = core.createSession();
const key = { chainId: ELYSIUM_TESTNET, accountIndex: 0, keyIndex: 0 };
const { commitment } = core.accountPublicKey(handle, key);
const vault = core.writeVault(handle, password);
core.closeSession(handle);
```

## Operations of the Developer API

`checkPreparation` checks that an operation prepared by the Developer API makes exactly the requested calls and costs no more than allowed. It returns the operation for the signature and its content, to be shown to the owner first.

```ts
const request = { chainId: ELYSIUM_TESTNET, account, calls: [{ target, value, data }], maxCost };
const answer = await fetch(`${api}/v1/operations/preparations`, {
  method: 'POST',
  headers: { 'content-type': 'application/json', authorization: `Bearer ${accessKey}` },
  body: preparationBody(request),
});
const { entryPoint, operation, content } = checkPreparation(core, request, await answer.json());
// After the owner has seen `content` and agreed:
const signature = core.signOperation(handle, key, content.purpose, entryPoint, operation);
```

The implementation of the account and the result of the simulation are statements of the API. Check them through a node that you choose.

## Notes

* `Core.create()` compiles and instantiates `core.wasm` of the package. It also takes the bytes of the module, a compiled module, a response or a URL.
* The methods are synchronous and run one at a time. Errors are thrown as `CoreError` with the numeric code of the Rust crates.
* Sessions keep the master secret inside the WebAssembly instance and are reached through handles, as set in [decision 0044](https://github.com/Quansium/docs/blob/main/decisions/0044-session-handles.md).
* Passwords and phrases are copied into the instance, and Core erases the copies after the call. JavaScript strings cannot be erased.
* The tests in `test/suite.mjs` run in Node.js with `npm test` and in Chromium, Firefox and WebKit with `npm run test:browsers`. They include the [test vectors](https://github.com/Quansium/core/tree/main/vectors) of the repository.
* `node bench/criteria.mjs [samples] [output.json]` measures the success criteria of the [Core requirements](https://github.com/Quansium/docs/blob/main/requirements/core.md) in the three browsers: the 50th and 95th percentiles of hybrid signing and verification of user operations, and the size of the module with gzip and brotli. The results of the reference device are in [`timing/results`](https://github.com/Quansium/core/tree/main/timing/results).

The design is described in the [design of Core](https://github.com/Quansium/docs/blob/main/architecture/core.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). The notices of the libraries in `core.wasm` are in `THIRD-PARTY-NOTICES.txt`.
