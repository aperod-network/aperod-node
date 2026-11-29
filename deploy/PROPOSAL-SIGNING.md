# Local proposal signing safety

The node executable requires a durable proposal-signing store. It builds an
unsigned block, checks block economics, stake transactions, transaction proofs
and witness rules, and prepares AVM execution before signing the header.
Rejected preflight candidates do not consume a signing reservation.

Before calling the private signing key, the engine synchronously persists a
reservation containing the genesis, height, collateral identity, signing
authority and exact header hash. Concurrent writers cannot reserve distinct
headers at the same height. The exact same header may be retried, but a new
timestamp, round, parent, commitment or authority is not the same proposal.
Signing-height regression and chain changes for that identity are rejected.

The reservation is deliberately separate from canonical block rollback.
An error after reservation stops the engine instead of drafting a different
block at the reserved height. A failed canonical commit rolls back canonical
state but must not delete this signing fence.

## Recovery boundary

A reservation is not a block, a signature, a finality certificate or proof
of a slashable offense. It may exist even if the process stopped before
signing. The node does not currently persist a complete proposal draft for
automatic resumption. A crash or failure in this interval can therefore
require operator intervention and safe roll-forward; this protects signing
safety at the cost of availability.

Do not delete the fence to resume production or rewind the database and assume
that an old height is safe to sign again. Restoring an older database can also
restore older signer state. This database-local guard does not detect backup
rollback, copies running on two machines, earlier signatures made before the
guard was installed, or theft of the private key. Recovery needs separately
preserved signer evidence and a verified chain/finality decision.

In-memory library fixtures can explicitly leave
`RequireDurableProposalSigning` false with no store. Such an engine has no
durable signing guarantee and is not the executable's production configuration.
All store-backed engines reserve before signing regardless of that flag.

This protection does not implement monetary slashing, quorum view-change,
threshold signatures or retroactive witness commitments. It changes local
signing safety, not historical block validation or network activation rules.
