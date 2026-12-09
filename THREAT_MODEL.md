# Threat model

## Goal

Help an analyst triage a local authentication event export for a burst of failures followed by a successful login from the same source. This is an educational detector, not an automated response system.

## Protected assets and boundaries

- Input: a JSON Lines file explicitly selected by the operator.
- Output: a JSON summary that contains source addresses, counts, usernames, and timestamps already present in the input.
- Trust boundary: the input file is untrusted. Each line is parsed as data, malformed records are skipped, and no event content is executed.
- Network boundary: the program does not make network connections or modify source files.

## In scope

- Invalid JSON, unsupported event names, invalid IP addresses, and timestamps without an explicit timezone.
- Repeated failures from one IP inside a configurable rolling time window.
- A successful login from the same source after the failure threshold is reached.

## Out of scope and limitations

- Attribution, intent, account compromise confirmation, geolocation, reputation lookups, and automated blocking.
- Distributed attacks across many source addresses, NAT/proxy ambiguity, clock skew, and vendor-specific log normalization.
- This summary is not a SIEM rule and should be correlated with identity-provider and endpoint evidence before response.

## Safe operation

Use synthetic data or logs you are authorized to process. Reports can contain personal data; store and share them under your organization's logging policy.
