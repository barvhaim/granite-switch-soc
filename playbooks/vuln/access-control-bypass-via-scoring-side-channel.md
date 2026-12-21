---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 17
single_source_claims: 17
uncited_claims: 0
confidence: low
from_proposal: 20261205-165950.json
---

# Field-level access control bypassed through scoring, ranking and other side channels

## When it applies
- A search engine or database enforces fine-grained access control (field-level or document-level security), and plugins add query features such as k-NN, aggregations or ranking. [ac64ba87a756a974]
- Vector databases or RAG stores where embeddings encode sensitive content. [ac64ba87a756a974]

## Root cause (OpenSearch k-NN, fixed in 3.10.0 according to the card's open questions)
The k-NN plugin unwrapped the filtered reader that enforces field-level security (FLS) and scored against the raw reader underneath. Lexical search respected FLS, but vector fields hidden by FLS still affected which documents were candidates, their scores and their ranking. This is one source, with a reproduced result. [ac64ba87a756a974]

## How it was found / exploited
1. **Hide a vector field with FLS and run k-NN as the restricted role.** Scores still came back for the hidden field. [ac64ba87a756a974]
2. **Invert the score function using the docs.** For L2, score = 1/(1+d), where d is the squared Euclidean distance, so d = 1/score − 1. [ac64ba87a756a974]
3. **Probe with n+1 vectors:** the zero vector and the n unit basis vectors. Then x_i = (d(0) − d(e_i) + 1)/2. [ac64ba87a756a974]
4. **Target one document.** Add a boolean filter on visible fields and raise k so the target enters the candidate set. [ac64ba87a756a974]
5. **Confirm on a live index.** A hidden vector [3.25, 4.75] was recovered as [3.25000049, 4.74999951]. Then confirm the root cause in the plugin source. [ac64ba87a756a974]

## Investigation path for new targets
1. List every query path: read, search, sort, score, aggregate, highlight, explain. For each, check whether it reads through the security wrapper or reaches the raw delegate. [ac64ba87a756a974]
2. In the plugin source, grep for `unwrap`, `getDelegate`, `underlying` and direct access to the internal reader. Check that the reader actually used is the filtered one, not just that a wrapper exists somewhere. [ac64ba87a756a974]
3. For every observable output a hidden value could influence (scores, order, facet counts, timing), ask whether it is deterministic and invertible. If it is, expect recovery in O(n) probes. [ac64ba87a756a974]

## Variant hypotheses
- Cosine and inner-product metrics. Their leakage properties are untested. [ac64ba87a756a974]
- Other vector databases with role-based field access (Weaviate, Milvus, Qdrant, Pinecone): test whether scores come back for hidden vectors. [ac64ba87a756a974]
- Other OpenSearch or Elasticsearch plugins added after FLS was introduced. Plugins added later often miss the core security invariants. [ac64ba87a756a974]

## Detection ideas
- Within one index, a sequence of k-NN queries with the same filter clause but varying vectors, where the vectors are zero or one-hot. About n+1 such queries for an n-dimensional field is the pattern. [ac64ba87a756a974]
- Unusually high k compared with the baseline, which typically runs 5 to 20 according to the cloud specialist. [ac64ba87a756a974]

## Pitfalls
- "The field isn't returned" does not mean "the field isn't used". Test influence, not just disclosure. [ac64ba87a756a974]
- The post's timeline uses 2026 dates, and its author queried this. Verify the fix version before citing it. [ac64ba87a756a974]

## Sources
- ac64ba87a756a974: https://hackernoon.com/how-a-side-channel-attack-exposed-hidden-data-in-opensearch?source=rss
