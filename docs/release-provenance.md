# Release provenance

## Version history

| Milestone | Git reference | Evidence |
|---|---|---|
| PortSwigger source baseline | `291034081160bc944b6df3eccd60c6fc99b477e1` | [Upstream commit](https://github.com/PortSwigger/mcp-server/commit/291034081160bc944b6df3eccd60c6fc99b477e1) |
| Burp MCP Custom `1.0.0-custom` | `v1.0.0-custom` points to `8dbdd71bb3e4f0b2d4a21894b2f4825b7cdc1c78` | Verified package assembled on 25 November 2026 and published on 1 December 2026. Its JAR manifest records implementation version `1.4.0`. [Stable release](https://github.com/sangamLPU/burp-mcp-v1.5/releases/tag/v1.0.0-custom) |
| Clean default branch baseline | `60429b449366aa76e25897f99975e4689d122048` | Root snapshot with attribution and two-platform CI. Windows and Ubuntu each passed 163 tests and packaged the extension with Java 21. [CI run](https://github.com/sangamLPU/burp-mcp-v1.5/actions/runs/46664484033) |

The [localhost verification report](localhost-verification-report.md) records the runtime evidence and documented limitations. The [licensing notes](../releases/1.0.0-custom/LICENSING.md) identify the source revision of the embedded upstream Stdio proxy and its notices.

## Published attachment checksums

| File | SHA-256 |
|---|---|
| `burp-mcp-all.jar` | `98077d3013783f5846376b2a297585b4ec12b34ef6df6d8bde2dab9117ac0799` |
| `burp-mcp-1.0.0-custom.zip` | `24c615da2dda34615fcf89ca1e9d06982dff15416fd63d969dbceae54944f9de` |
| `source.zip` | `4a656c3e12969cb008bdb7d5c8fc1c5ebb347522ccf8534148d9c5db2b1053f8` |
| `SHA256SUMS.txt` | `3870feb9631e5799720aae0a42f6501b20871e0092d5491154821096490c3ab7` |
| `SHA256SUMS-release.txt` | `a9e7df49639761241ec936c37e48404e943a4bb8441eff943446f358c4f8ce20` |

Use the [complete release checksums](https://github.com/sangamLPU/burp-mcp-v1.5/releases/download/v1.0.0-custom/SHA256SUMS-release.txt) to verify the JAR, release ZIP, source ZIP, and original checksum file. For example, run `sha256sum -c SHA256SUMS-release.txt` in a directory containing those files.

## Sign future commits and release tags

Use a maintainer-approved key configured in Git and register its public key as a signing key on GitHub. With that key available, sign new commits with `git commit -S` and create new annotated release tags with `git tag -s <new-release-tag> <release-commit>`. Check the pushed commit and tag for GitHub's **Verified** status. The published `v1.0.0-custom` tag and the root snapshot are unsigned historical objects. A future signed tag can attest to the historical commit and its artifact digests without moving the published tag. [Configure a signing key](https://docs.github.com/en/authentication/managing-commit-signature-verification/telling-git-about-your-signing-key) · [Check signature verification](https://docs.github.com/en/authentication/troubleshooting-commit-signature-verification/checking-your-commit-and-tag-signature-verification-status)

## Archive the existing release on Zenodo

1. Sign in to Zenodo and create a new upload with **Software** as the resource type. For this already-published version, use a manual deposit. First check for an existing record for the same release to avoid creating a duplicate DOI. [Create a Zenodo upload](https://help.zenodo.org/docs/deposit/create-new-upload/)
2. Upload the verified JAR, release ZIP, source ZIP, and both checksum files from the official GitHub release. The release ZIP and source ZIP carry the corresponding source and attribution. Enter the title **Burp MCP Custom**, version `1.0.0-custom`, publication date **2026-12-01**, and GPL-3.0. Credit the custom project maintainer and the original PortSwigger project using the names and roles from [AUTHORS.md](../AUTHORS.md). Add the GitHub release and upstream repository as related links.
3. Reserve a DOI in the draft if it is needed before publication. Review the metadata and publish the deposit, then verify that the version-specific DOI resolves to the expected record and files. Add that DOI to `CITATION.cff` in a normal follow-up commit. [Reserve or use a DOI](https://help.zenodo.org/docs/deposit/describe-records/reserve-doi/)
4. For future releases, enable the repository in Zenodo’s GitHub integration before publishing the GitHub release. Check the resulting deposit's file list and metadata, especially when release assets include binaries and checksum files. [Enable the GitHub repository](https://help.zenodo.org/docs/github/enable-repository/) · [Archive a GitHub release](https://help.zenodo.org/docs/github/archive-software/github-upload/)

## About section for the next build

Add an **About** control in the existing MCP tab. Show the running build version from package metadata, the maintainer handle, the canonical GitHub URL, and an explicit credit to PortSwigger and upstream contributors for the original extension. Include a link to this project's GPL-3.0 license and third-party notices.

Keep the display read-only. Test that it opens with rewriting OFF, shows the loaded build's version, handles missing package metadata, and gives users a copyable repository URL. Verify it in Burp Community Edition before distributing the next build.
