# ADR-0028: A pull-only registry is outside K5.3's audience set

- **Status:** Accepted
- **Date:** 2026-12-01
- **Amended:** 2026-12-02 (decision 1: any registry audience, with or without a credential, from
  v0.11.1; v0.11.0 left out only `credential.backend: none`)
- **Deciders:** Erick Bourgeois
- **Related:** Extends [ADR-0022](0022-a-registry-audience-marked-by-role.md) (`role: registry`);
  [ADR-0020](0020-sandbox-audience.md) (definitions and the catalog lint resolves grants against);
  [ADR-0013](0013-bundle-v3-routes-and-v1alpha2.md) (what counts under K5.3). In mediatore: ADR-0063
  (the image pull goes through the claim's proxy and a gateway), ADR-0082 (a registry with no
  credential answers a Bearer challenge itself), the `PolicyConformant` condition (ADR-0026 there).
  Threat model K5.3, T5.3.

## Context

K5.3 is the audience set: each downstream service the sandbox may get a token for, and so may call.
`L005` holds a policy to its step: `R0` none, `R1` one, `R2` and above any number. It counts every
entry of `spec.audiences`.

Since ADR-0022 an audience can be an image registry. mediatore serves a registry audience's routes
to the pool's image puller alone; the workload asking for them gets `404 pull_only`, its jail's table
does not list them, and `GET /v1/me` leaves them out (mediatore ADR-0063). Every registry audience is
pull-only in that sense, whatever its credential. A registry with no credential (`backend: none`)
mints and places nothing, and since mediatore ADR-0082 an anonymous Bearer challenge is answered by
the claim's proxy, in memory. A registry with one, such as the private registry a team builds its
sandbox harness into, has its pull credential placed for the puller: at the gateway, where the VM
never sees it (mediatore ADR-0043), or in the claim's proxy. In neither case does the workload get
the token or a route to the host.

Each policy has to grant the registry its sandboxes' image comes from, a shared mirror or a team's
own registry, for its sandboxes to be conformant: mediatore records `PolicyConformant=False`, `P001 audience mirror is not
in the bundle`, for every claim whose policy does not, and refuses them under `policy.audiences:
enforce`. Counted under K5.3, that grant uses up the one audience `hardened` and `standard` allow.
Every such policy then needs a K5.3 `R2` grant (DataOwner, at most 30 days, renewed for ever) for a
host its workload can never call, or the policy gives up the audience it exists for. Both widen the
record of what the sandbox may reach without widening what it reaches, which is the opposite of what
the knob is for.

## Decision

1. **A grant of a registry audience is not counted against K5.3.** `L005`'s count leaves out a
   grant whose definition, resolved as `L027` and `L028` resolve it, has `role: registry`, with or
   without a credential: the credential is the puller's, not the workload's. Everything else counts
   as before: an API audience, and a grant whose definition is missing. Where a registry's
   credential sits is a placement question, held by the rules that hold every audience's placement
   (a team audience in the proxy is `L029`; a team's backend is `secret` or `none`, `L022`), not by
   K5.3.
2. **No catalog, no exemption.** Without the audience definitions (`notaio lint` without
   `--platform-audience-namespace`, a controller without `NOTAIO_AUDIENCE_PLATFORM_NAMESPACE`) the
   role cannot be read, so every grant counts. This fails closed: a policy that passes without a
   catalog passes with one.
3. **Only the count changes.** The grant is still a grant: it is linted against its definition
   (`L027`, `L028`, `L037` on the definition), it must be inside the policy's ceiling (`L014`, so
   Security still approves every registry host), it is signed in the bundle, and the bundle's schema
   does not change. The wildcard and duplicate checks of `L005` still apply to it.
4. **The knob is read, not changed.** The register's K5.3 is "audience set"; this ADR records that a
   registry the workload can neither call nor hold a credential for is not in that set. The steps,
   the owner (DataOwner) and the profiles do not change. The threat model mapping says so in its
   K5.3 row.

Implemented 2026-12-01 (threat model pass done the same day).

The CALM step is deferred: notaio has no CALM model yet, so `docs/architecture.md` takes the change
(ADD rule, step 2).

## Consequences

- A policy on `hardened` or `standard` can grant its one audience and the registry its image comes
  from, a shared mirror or the team's private registry with its pull secret, with no knob grant, and
  its sandboxes are conformant.
- The exemption rests on the consumer keeping registry routes from the workload (mediatore
  ADR-0063). A consumer that served a registry to the workload would make this count wrong; the
  role is signed so that a consumer that predates it refuses the bundle instead (ADR-0022).
- Not decided here: whether a profile at K5.3 `R0` (`fortress`) should pull images through the proxy
  at all. The count admits it; other knobs decide it.

### STRIDE

| Threat | Category | Control |
| --- | --- | --- |
| An API audience relabelled `role: registry` to escape the count | E | `L037` holds a registry definition to `GET` and `HEAD`; mediatore serves a registry's routes to the puller alone (`404 pull_only` to the workload); Security approves the host in the ceiling (`L014`) |
| A credential handed to the workload under the exemption | E | A registry's credential is placed for the puller alone, at the gateway or in the proxy (mediatore ADR-0043, ADR-0063); its routes are `GET` and `HEAD` under `/v2/` (`L037`), so even a token with write scope is used only to read; a team's backend is `secret` or `none` (`L022`) |
| A policy that passes only because the catalog was not read | E | Decision 2: no catalog, every grant counts |
