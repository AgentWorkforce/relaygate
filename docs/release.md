# Releasing the relaygate image

The release workflow publishes a standalone, immutable relaygate image. It
does not deploy relaygate or call a cloud-provider workflow.

1. Merge the reviewed source and release-workflow changes to `main`.
2. From **Actions → Release relaygate image → Run workflow**, select `main`.
3. Supply a new `vMAJOR.MINOR.PATCH` OCI tag, the exact 40-character `main`
   commit as `source_sha`, and `publish-relaygate` as the confirmation.
4. Record the successful workflow URL, source commit and OCI index digest.

The workflow fails closed unless the dispatch names its own `main` commit and
the release tag is absent. It tests that exact commit, publishes Linux amd64
and arm64 images, embeds an SBOM and max-mode BuildKit provenance, creates a
GitHub build-provenance attestation, and verifies all three forms of evidence
for both platforms. The build first uses a unique staging tag. Only after every
verification passes does the workflow promote that exact OCI index digest to
the requested release tag, so a failed evidence check cannot publish a release.

Verify the GitHub attestation independently with:

```sh
gh attestation verify \
  oci://ghcr.io/agentworkforce/relaygate@sha256:<digest> \
  --repo AgentWorkforce/relaygate
```

Consumers should pin the OCI index digest, not a mutable tag.

## Before a release that reserves gids at or above 1000000

Check the policy this instance will load before upgrading. `parsePolicy` refuses every gid at or above 1000000. A file-backed process throws while it loads that policy and does not start. A Control-backed process whose only cached policy contains one applies no policy, and a guarded request answers 503 `relaygate_unavailable` until a policy without those gids is published.

For each such gid, choose a replacement below 1000000 and update every stored reference, not only the policy. That is the agent's primary gid and extra groups, each session's owning gid and ACL, and each stream's owning gid and ACL. Renumbering the policy alone leaves the stored gids in place. The reserved-range check stays.

Also check every owning gid agents use when registering streams, including gids below 1000000. An omitted `gid` selects the agent's stored primary gid; an explicitly supplied `gid` may select a stored supplementary gid. Each selected gid must still be defined in the current policy. If one is not, restore its policy group or select a different defined gid the agent holds. Otherwise registration returns 403 even when the agent belongs to the stream prefix's group.
