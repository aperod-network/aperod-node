# Version-one block header upgrade

## Proposed Mainnet boundary: 4,220,000

This source candidate schedules version-one block headers from height
**4,220,000**, inclusive. It is not a statement that the candidate has been
approved for installation or that activation has already happened.

Before that height, version-zero headers and their historical hashes remain
unchanged. From that height, every accepted block must use version one and
commit to the complete, final ordered transaction witnesses. Transaction IDs
and transaction signing messages do not change. Historical blocks are not
rewritten, and this upgrade does not recover missing historical block bodies.

## Operators

- Upgrade every producer, relay, full node and any client that independently
  verifies block headers before the boundary. Old header verifiers cannot
  follow version-one blocks. Mixed schedules can cause a halt or a split.
- Use only the verified, coordinated release. A source candidate or a passing
  test is not installation approval.
- On Mainnet, an omitted or zero `consensus.witness_activation_height` resolves
  to the compiled boundary, **not** to a disabled rule. The explicit value
  `4220000` is also accepted. Other values are rejected at startup.
- Development networks retain configurable schedules; zero disables the
  versioned-header rule there. Do not use development settings as a Mainnet
  override.
- Preserve each node's existing data, genesis, validator/TLS identities and
  non-validator role. Stop a source cleanly before copying its LevelDB; never
  copy validator or TLS private keys to a relay.
- Confirm the approved executable identity, existing chain identity, common
  canonical hashes, peer connectivity and readiness before releasing any
  planned producer safety barrier.
- Once version-one blocks are canonical, an old binary is not a safe rollback.
  Do not rewind the database or silently move the boundary to recover service.

## Verification

At the same canonical heights on upgraded nodes, verify:

1. The block immediately before the boundary has `header_version: 0`.
2. The boundary block has `header_version: 1` and its `witness_root` matches the
   complete ordered transaction bodies.
3. The header signature authenticates the version-one block identity.
4. Later canonical hashes agree, and closing/reopening storage preserves them.

The native block API exposes `header_version` and, for version one,
`witness_root`. Existing transaction lookup IDs remain valid; applications
must not substitute a transaction ID for the full transaction witness hash.
