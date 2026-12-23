# Releasing

This guide describes how the maintainer publishes a version of `quansium-verify`, `quansium-core` and `@quansium/core`. It follows decisions [0047](https://github.com/Quansium/docs/blob/main/decisions/0047-release-publication.md) and [0079](https://github.com/Quansium/docs/blob/main/decisions/0079-npm-staged-publishing.md).

* A version in a registry is permanent. Its number cannot be used again.
* A pushed version tag cannot be moved or deleted. A failed release gets a new version.
* No token is stored in GitHub, in the repository or in a file. Tokens and passwords are typed by the maintainer and never sent to anyone.

## Prepare the version

1. The [timing tests](timing/README.md) have passed for the code of the release, and their results are merged.
2. A pull request sets the new version, for example `0.2.0`, in these files:

   * `Cargo.toml`, twice: the version of the workspace and the required version of `quansium-verify`
   * `Cargo.lock` and `fuzz/Cargo.lock`
   * `typescript/package.json` and `typescript/package-lock.json`
   * `CHANGELOG.md`, with a section for the version

3. After the merge, all checks on `main` are green.

## Create the tag

The tag starts the workflow `release`.

```sh
git switch main
git pull --ff-only
git tag -s v0.2.0 -m "Core 0.2.0"
git push origin v0.2.0
```

## Compare the files

The job `publish` waits until the files of the workflow are compared with a build on another computer. The files are in the artifact `release` of the run:

```sh
gh run list -R Quansium/core --workflow release --limit 1
gh run download RUN_ID -R Quansium/core --name release --dir release-files
```

On Linux, in a new clone of the tag, the first command builds the module and both crates again. The second needs Node.js, runs on any system and builds the npm package again.

```sh
git clone --branch v0.2.0 https://github.com/Quansium/core core-release
cd core-release
python3 scripts/release.py crates ../release-files
python3 scripts/release.py npm ../release-files
```

Every line must start with `same`. After `DIFFERENT` the release is rejected and the cause is found first.

## Approve the release

1. On the page of the run, the maintainer selects Review deployments, the environment `release` and Approve and deploy. The workflow attests the files, publishes the crates and stages the npm package.
2. The staged package is compared before the second approval. The hash must be the one in `SHA256SUMS`.

   ```sh
   npm login
   npm stage list @quansium/core
   npm stage download STAGE_ID
   sha256sum quansium-core-*.tgz
   ```

3. The maintainer approves the package on npmjs.com or with `npm stage approve STAGE_ID`, and confirms it with a security key. `npm logout` ends the session.
4. The job `registries` waits up to an hour for this approval and compares the registries with the files. After a later approval, only the failed jobs run again. Then the workflow creates the release on GitHub.

## Check the result

* `gh attestation verify FILE --repo Quansium/core` succeeds for the files of the release.
* The page of the package on npm shows its provenance.
* The documentation of both crates is built on docs.rs.

## First version of the packages

Trusted publishing needs an existing package, so the maintainer publishes the first version by hand. The tag and the comparison are the same as above. The publication takes place before the approval on GitHub.

### Accounts

* crates.io: the login uses the GitHub account of the project. The e-mail address is verified in the account settings.
* npm: the account uses phishing-resistant two-factor authentication, and its recovery codes are stored offline. The free organization `quansium` provides the scope `@quansium`.

### Crates

1. On crates.io, the maintainer creates a token with the shortest expiry, only the scope `publish-new`, and only the crates `quansium-verify` and `quansium-core`.
2. In the clone used for the comparison, the token is typed without being shown or stored. `--no-verify` is used because the comparison has already built the crates, so no code of dependencies runs with the token.

   ```sh
   read -rs CARGO_REGISTRY_TOKEN && export CARGO_REGISTRY_TOKEN
   cargo publish --locked --no-verify -p quansium-verify -p quansium-core
   unset CARGO_REGISTRY_TOKEN
   ```

3. The token is revoked on crates.io.

### npm package

The package is the compared file of the workflow. `npm login` opens a session of [two hours](https://github.blog/changelog/2025-12-09-npm-classic-tokens-revoked-session-based-auth-and-cli-token-management-now-available/), so no access token is created, and npm asks for the security key before the publication.

```sh
npm login
npm publish --access public ./release-files/quansium-core-0.1.0.tgz
npm logout
```

### Approval

The approval on GitHub follows the publication. The workflow finds the version in both registries, compares the hashes, attests the files and creates the release. It publishes nothing again.

### Trusted publishing

Right after the first version, both registries are closed for tokens, and crates.io gets its trusted publisher:

| Registry | Setting | Value |
| --- | --- | --- |
| crates.io, for each crate | Trusted publisher, GitHub | Owner `Quansium`, repository `core`, workflow `release.yml`, environment `release` |
| crates.io, for each crate | Publication only through trusted publishing | On |
| npm | Publishing access | Require two-factor authentication and disallow tokens |

The trusted publisher of npm is configured on the day of the next release, because it [expires](https://docs.npmjs.com/trusted-publishers) without a publication within two days:

| Field | Value |
| --- | --- |
| Organization or user | `Quansium` |
| Repository | `core` |
| Workflow filename | `release.yml` |
| Environment name | `release` |
| Allowed actions | Only `npm stage publish` |

## If something fails

| Situation | Action |
| --- | --- |
| A job fails before the approval | Run it again after a temporary error of a service. Otherwise correct the cause in a pull request and release a new version. |
| The files are different | Reject the deployment and find the cause |
| `publish` fails after some packages are published | Run the failed jobs again. Published packages are compared and skipped. |
| The staged npm package has another hash | `npm stage reject STAGE_ID`, then treat it as a security incident |
| A published version has an error | Release a corrected version, then `cargo yank --version VERSION` for both crates and `npm deprecate` for the package |
| A token or an account may be compromised | Revoke the token and all sessions, disable the workflow and compare both registries with the attested files |
