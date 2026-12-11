# Requirements: policy-kit

Contract-level requirements. Measurement requirements follow the estate
measurement standard (MS-1..MS-12): every crate declares its blast-radius
tier, and "not measured" is only allowed when documented here.

## Measurement tier (MS-1)

| Crate | Tier | Why | N/A items |
|-------|------|-----|-----------|
| policy-kit | T2 | security crate: fail-closed Rego evaluation, typed verdicts | MS-5, MS-6, MS-7, MS-8, MS-12: no hot path, service, binary, numeric output or telemetry |
