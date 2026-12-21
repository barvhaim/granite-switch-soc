---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 15
single_source_claims: 15
uncited_claims: 0
confidence: medium
from_proposal: 20261129-130219.json
---

# Type confusion from stale cached type metadata (DDL vs cached values)

## When it applies
- Databases, interpreters or runtimes where a type definition can be changed at runtime (ALTER TYPE/TABLE/DOMAIN, class redefinition) while values, plans or prepared statements built for the old definition are still alive. [d8cc2172e29e81d0-vuln]
- Any authenticated attacker who can create objects (e.g. a managed-Postgres tenant). [d8cc2172e29e81d0-vuln]

## Root cause (PostgreSQL CVE-2026-6460, one source)
A user can change the type of one field in a composite type while a value of that composite type is still held elsewhere, e.g. by a prepared query. When that value is read later, the server interprets the old bytes using the new field type. [d8cc2172e29e81d0-vuln] The ability to change column types dates from 2004, and exploitability was added in 2015. The fix lets the server detect that a value no longer matches its type, so it implies a type version check. [d8cc2172e29e81d0-vuln]

## Reproduction path (what the researcher did)
1. Create a composite type and prepare a query that holds a value of it. [d8cc2172e29e81d0-vuln]
2. `ALTER TYPE ... ALTER ATTRIBUTE ... TYPE ...` on one field. [d8cc2172e29e81d0-vuln]
3. EXECUTE the prepared statement. The crash confirms the confusion. [d8cc2172e29e81d0-vuln]
4. Pick field-type pairs so that a pointer or varlena header is read as an integer, which leaks addresses and defeats ASLR. Then turn it into a write or a forged pointer for code execution as the postgres OS user. The final SQL was not published. [d8cc2172e29e81d0-vuln]
5. Re-run on managed services. It worked on Aurora/RDS, Azure, AlloyDB, Supabase, Databricks and Ubicloud, because customers keep the DDL. [d8cc2172e29e81d0-vuln]

## Variant checks to run
- Every other DDL that changes layout (ALTER TABLE column type, ALTER DOMAIN, DROP/ADD ATTRIBUTE): check whether the plan cache, PL/pgSQL function state, cursors, portals and replication slots get invalidated or re-checked. [d8cc2172e29e81d0-vuln]
- In other engines, grep for caches keyed by type OID or name that hold no version or generation counter, and for paths that read cached datums without re-reading the catalog. [d8cc2172e29e81d0-vuln]
- The same shape in JITs: an assumption about element kind or type is checked once, then invalidated mid-operation by a callback. See the Array.prototype.sort bug in playbooks/chrome-full-chain-construction.md. [4f5ca8613b6408a0-vuln]
- Use git blame on each precondition separately. The root cause can predate exploitability by years. [d8cc2172e29e81d0-vuln]
- Test with an account that has only default PUBLIC rights to separate crash-only impact from full exploitation. [d8cc2172e29e81d0-vuln]

## Detection
- A session that PREPAREs a statement using a composite type, then runs ALTER TYPE on that type, then EXECUTEs, in quick succession. Backend crashes (signal 11) right after ALTER TYPE. [d8cc2172e29e81d0-vuln]

## Pitfalls
- Don't plan this as a misconfiguration pentest. The bug is memory corruption reachable through ordinary SQL. [d8cc2172e29e81d0-vuln]
- EOL branches (14 and older) get no patch. Inventory them separately. [d8cc2172e29e81d0-vuln]

## Sources
- d8cc2172e29e81d0-vuln: https://thehackernews.com/2026/11/postgresql-patches-52-flaws-including.html
- 4f5ca8613b6408a0-vuln: https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit
