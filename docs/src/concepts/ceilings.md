# ExposureCeiling

An **ExposureCeiling** is the approved maximum of what one policy may expose: the audiences it may
get tokens for, the hosts it may call, its tools and its longest lease. It has the same name and
namespace as its [SandboxPolicy](policies.md). It exists because lint rules check each part of a
policy against its knobs, but no rule can say "this team should reach exactly these systems". A
person in the `Security` role says that, once, here.

```yaml
apiVersion: sandbox.firestoned.io/v1alpha2
kind: ExposureCeiling
metadata:
  name: agent-default        # the policy's name
  namespace: sandboxes
  annotations:
    sandbox.firestoned.io/ceiling-serial: "1"   # raised on every change, see below
spec:
  audiences:
    - name: internal-git
      access: Read           # GET, HEAD and git fetch; Write allows any method
      maxTtlSeconds: 300
      endpoints: ["git.foo.io:443"]   # where its token may be used
      dataScope: Internal    # LabOnly lets a Lab policy expose it; unset means Internal
      # traps: { body: skip }  # approves an audience that skips tripwire body checks
  profiles: [hardened]       # the profiles the policy may use
  egressHosts: []            # host:port
  tools: []
  maxLeaseSeconds: 14400
  approvals:
    - role: Security
      reference: https://github.com/firestoned/notaio/pull/1
```

This is `examples/exposureceiling-agent-default.yaml`.

## How it is checked

notaio computes the policy's `status.maxExposure` from the compiled content, active grants
included, and compares it with the ceiling:

| Finding | Code | `Ready` reason |
| --- | --- | --- |
| No ceiling with the policy's name | `L015` | `NoApprovedCeiling` |
| The ceiling has no `Security` approval with a reference | `L016` | `CeilingNotApproved` |
| An approval whose `reference` is not an `https://` link to the review, or is outside the operator's allowed prefixes | `L048` | `CeilingNotApproved` |
| An audience, an audience endpoint, a host or a tool the ceiling does not list, more access or a longer token than it allows, a method other than `GET` or `HEAD` on an audience it approves as `Read`, or a longer lease | `L014` | `ExposureAboveCeiling` |
| A serial annotation that is not a decimal integer from 1 to 2^53 - 1 | `L045` | `CeilingNotApproved` |
| A serial below the one recorded for the policy, or none once one was recorded | none (needs the cluster's record) | `CeilingSerialBelowRecorded` |
| A policy on a `LabOnly` profile exposes an audience the ceiling does not classify `LabOnly` | `L020` | `ExposureAboveCeiling` |
| The policy's profile is not in `profiles`, or `profiles` is empty and the profile is `LabOnly` | `L046` | `ExposureAboveCeiling` |
| `profiles` is empty and the profile is not `LabOnly` (a warning: the policy publishes) | `L046` | none |
| A ceiling list past its bound: more than 160 audiences, 16 endpoints on one audience, 320 egress hosts, 320 tools, 16 profiles or 16 approvals (five times a policy's lists, so a composite fits). Nothing else is checked against it | `L043` | `ExposureAboveCeiling` |

In each case nothing new is published, and `maxExposure` is still reported so the approvers can see
exactly what they are being asked to approve. The same check runs in `notaio lint` on the policy
repository's pull requests, so a change that would not publish fails review first.

## The profile is part of the approval

The profile sets every knob a policy starts from, so moving a policy to another profile can relax
more than any grant could, and a `LabOnly` profile also switches off half of the toxic-combination
check. `profiles` lists the profiles Security approves for the policy; a policy on any other
publishes nothing. A ceiling with no `profiles` never approves a `LabOnly` profile, and approves
any other with a warning asking for the list, so existing ceilings keep working through an
upgrade. Upgrade notaio first, then add `profiles` to each ceiling: a CRD that does not know the
field drops it.

## Read means reads

`status.maxExposure` lists, for each audience, the `methods` the sandbox may call there: from the
grant's rules, or from its definition's when the grant has none, and `*` for every method. An
audience the ceiling approves as `Read` may expose `GET` and `HEAD`, and `POST` only for a git
fetch (a path whose last segment is `git-upload-pack`, git's read-only clone and fetch), which
`maxExposure` shows as `readOnly: true`. The policy is held to the
same rule on its own (`L044`), so approving `Read` approves reads, whatever the rules say later.

## The serial

A ceiling carries a serial in the annotation `sandbox.firestoned.io/ceiling-serial`, raised on
every change to it. notaio records the highest serial it has accepted in the policy's
`status.ceilingSerial` and refuses a ceiling below it, or one without a serial once one was
recorded. A signature says who approved a ceiling, not that nothing newer exists: when ceilings
are delivered as signed artifacts, every ceiling ever signed still verifies, and the serial is
what stops an older, wider one from coming back through the registry.

- A ceiling with no serial, on a policy with no record, is checked as before. The first serial
  starts the record.
- To undo a ceiling change, make a new change with a higher serial. Never reuse a lower one.
- The record is on the policy: deleting and recreating the ceiling keeps it; deleting and
  recreating the policy starts over, as its bundle version series does.
- A serial set too high by mistake is fixed by a ceiling at or above it, or by recreating the
  policy.

## Tripwire body checks

An audience may be marked `traps.body: skip`: its request bodies are not matched for tripwire
bait, because they carry the agent's own conversation (a model API). That lets bait leave
the VM in a body to that audience, so the mark is Security's to approve, per policy and per
audience: the ceiling's entry says `traps: {body: skip}`, or a policy that grants a `skip`
audience publishes no bundle (`L014`). Unset approves no skip, so every existing ceiling keeps its
meaning. Approve it only for an audience that is the agent's model.

## Lab audiences

The Lab profile may combine untrusted content with an open outbound channel because it holds no
sensitive data ([knobs](knobs.md#rules-that-span-knobs)). Its audiences are where that could stop
being true, so each ceiling audience says what data it serves: `dataScope: LabOnly` or `Internal`.
A policy on a `LabOnly` profile may expose
only `LabOnly` audiences (`L020`); policies on other profiles may expose either.

An audience without `dataScope` is `Internal`. Calling an audience lab loosens what a Lab policy may
do with it, so it is the ceiling's approver, Security, who says so, never the policy's author.

Each ceiling classifies its own audiences, so two ceilings can disagree about the same one: lab in
one, internal (or unset) in the other. One of them is then wrong. `notaio lint` warns on both
(`L021`) when it sees both, which on a policy repository is before Security signs either. It is a
warning, not an error, because each policy is still checked against its own ceiling; the
controller does not report it.

Before upgrading to a notaio with `L020`, classify the audiences of every ceiling whose policy uses
a `LabOnly` profile; `notaio lint` on the policy repository lists any that are missing. Otherwise
those policies stop publishing on the first reconcile, and their sandboxes can mint nothing once the
last bundle expires.

## Why it is a separate object

Widening what a policy can reach takes two approvals: the policy change, and the ceiling change.
Keep ceilings under a path in the policy repository that CODEOWNERS gives to the security
approvers. The controller only reads ceilings; it has no write access to them, and the GitOps-only
admission policy covers them like the other kinds.
