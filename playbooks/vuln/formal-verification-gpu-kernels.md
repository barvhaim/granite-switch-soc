---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 38
single_source_claims: 24
uncited_claims: 14
confidence: low
from_proposal: 20261204-082118.json
---

# Formal Verification of GPU Kernels for Silent Correctness Bugs

## When it applies
- Auditing GPU kernel code in AI/ML training infrastructure
- Investigating unexplained training instabilities or loss curve anomalies
- Reviewing numerical libraries (BLAS, cuDNN, FlashAttention, custom kernels)
- Assessing silent data corruption risks in GPU-accelerated workloads
- Code review of AI-generated or heavily optimized GPU kernels

## Root cause pattern
GPU kernels with silent correctness bugs produce numerically wrong results without crashes or visible errors. The bugs manifest only under specific input conditions (unusual dimensions, timing variations in async operations, edge-case tensor shapes) that test cases rarely cover. Common sources:
- Overlapping computation and memory transfer with race conditions
- Dynamic work partitioning based on input size with incorrect boundary handling
- Reduced-precision arithmetic (FP8, FP16) with accumulated rounding errors
- Compiler optimizations that violate mathematical invariants [2a30c7d3109b4bd7-vuln]

The trust boundary: kernel source code → compiler transformations → PTX assembly → executed instructions. Bugs can be introduced at any stage, and source-level testing doesn't catch compiler-introduced errors. [2a30c7d3109b4bd7-vuln]

## Investigation path
1. **Identify high-value kernel targets**: Prioritize widely-forked libraries (FlashAttention: 3,000+ forks, 25,000+ stars), kernels used in production training infrastructure, and kernels with complex optimizations (async memory overlap, dynamic work layout, reduced precision). [2a30c7d3109b4bd7-vuln]
2. **Define mathematical specification**: For each kernel, write the mathematical spec it should implement (matrix multiply, attention computation, reduction). This becomes the ground truth for verification. [2a30c7d3109b4bd7-vuln]
3. **Verify at PTX assembly level**: Obtain PTX output from NVCC/CUDA compiler. Formal verification must target PTX, not source, to capture compiler transformations. Tools like Lean proof assistant can model PTX instruction semantics. [2a30c7d3109b4bd7-vuln]
4. **Model GPU execution environment**: Verification must account for overlapping data transfers, dynamic work layouts based on input dimensions, and low-precision arithmetic semantics (FP8/FP16 rounding behavior). [2a30c7d3109b4bd7-vuln]
5. **Test with edge-case inputs**: When formal proof fails, it identifies specific breaking inputs. Run these inputs against the kernel to confirm the bug reproduces. Focus on unusual dimensions, prime-number sizes, power-of-two boundaries, and minimal/maximal input shapes. [2a30c7d3109b4bd7-vuln]
6. **Build reusable specifications**: Create spec libraries that can be reused across kernel versions and variants. TensorLean approach allows continuous verification as kernels evolve without rewriting proofs from scratch. [2a30c7d3109b4bd7-vuln]
7. **Monitor training for silent corruption indicators**: Beyond loss curves, instrument weight checksum validation, gradient magnitude tracking, and cross-replica consistency checks. Silent corruption often looks like normal training while weights drift. [2a30c7d3109b4bd7-vuln]

## Variant hypotheses
- Other optimized attention implementations (xFormers, Triton kernels, vendor-specific CUDA libraries) using similar async memory overlap and dynamic partitioning patterns [2a30c7d3109b4bd7-vuln]
- Matrix multiplication kernels (cuBLAS, custom GEMM) with tiling and register blocking optimizations
- Reduction kernels (sum, max, norm) with tree-based parallel reductions
- Custom fused operations (layer norm + attention, activation + quantization) where fusion creates new correctness boundaries
- AI-generated kernels from LLMs or autotuners - these will produce high-performance code with unknown correctness properties [2a30c7d3109b4bd7-vuln]

## Detection ideas
- **Weight checksum validation**: Independently compute checksums of model weights at regular intervals; alert on unexpected drift not explained by learning rate and gradient norms [2a30c7d3109b4bd7-vuln]
- **Cross-replica consistency**: In multi-GPU training, compare weight updates across replicas; silent corruption typically affects one GPU, causing divergence [2a30c7d3109b4bd7-vuln]
- **Gradient anomaly detection**: Track gradient magnitude statistics; silent corruption can produce outlier gradients that still yield finite loss
- **Numerical invariant checking**: For kernels with known mathematical properties (e.g., attention should sum to 1.0), assert these properties in production code and alert on violations
- **Input dimension fuzzing**: Systematically test kernels with unusual input shapes during CI/CD to surface dimension-dependent bugs before production

## Pitfalls
- **Testing at source level misses compiler bugs**: GPU compilers perform aggressive optimizations. Verification must target the actual executed instructions (PTX), not source code. [2a30c7d3109b4bd7-vuln]
- **Loss curves don't reveal silent corruption**: Training can appear healthy while weights accumulate errors. Meta traced 6 interruptions in 54 days to silent corruption; Google estimated one event per 1-2 weeks during Gemini training. [2a30c7d3109b4bd7-vuln]
- **Test cases have blind spots**: Edge-case input dimensions and timing-dependent async operations rarely appear in test suites. Formal verification finds inputs that break correctness, not just inputs developers thought to test. [2a30c7d3109b4bd7-vuln]
- **Widely-forked libraries amplify impact**: A bug in FlashAttention (3,000+ forks) affects thousands of downstream projects. Prioritize shared infrastructure over application-specific code. [2a30c7d3109b4bd7-vuln]
- **AI-generated kernels are coming**: When LLMs generate optimization candidates, human review won't scale. Machine-checkable proofs become the only viable correctness guarantee. [2a30c7d3109b4bd7-vuln]

## Takeaways
- To find silent correctness bugs in GPU kernels, verify numerical output against mathematical specification across edge-case input sizes, unusual dimensions, and timing variations in async operations - test cases won't cover these systematically [2a30c7d3109b4bd7-vuln]
- Verify at PTX assembly level, not source code: the gap between CUDA source and executed PTX is a trust boundary where compiler optimizations can introduce bugs that source-level analysis misses [2a30c7d3109b4bd7-vuln]
- Kernels that optimize via overlapping computation and memory transfer, dynamic work partitioning by input size, or reduced precision (FP8/FP16) create correctness risks that test cases rarely cover - these are high-value audit targets [2a30c7d3109b4bd7-vuln]
- Widely-forked libraries (FlashAttention: 3,000+ forks) amplify bug impact across the ML ecosystem; prioritize verification of shared infrastructure over application-specific code [2a30c7d3109b4bd7-vuln]
- Silent data corruption in ML training looks like normal loss curves while weights drift; instrument weight checksum validation independent of loss metrics when auditing training infrastructure [2a30c7d3109b4bd7-vuln]
- Reusable specifications make formal verification practical for fast-moving code; when reviewing verified kernels, check if the spec captures all real invariants or just easy-to-prove ones [2a30c7d3109b4bd7-vuln]
- When AI-generated GPU kernels become common, demand machine-checkable proofs as the baseline - human review won't scale to auto-generated optimization candidates [2a30c7d3109b4bd7-vuln]

## Real-world impact
TensorLean verification of 100+ production kernels from DeepSeek and FlashAttention found 25 bugs: 2 in DeepSeek, 23 in FlashAttention. All would silently corrupt training runs. Meta reported 6 training interruptions in 54 days due to silent corruption; Google estimated one event per 1-2 weeks during Gemini training. [2a30c7d3109b4bd7-vuln]

## Sources
- 2a30c7d3109b4bd7-vuln: https://hackernoon.com/certik-and-columbia-university-bring-math-proofs-to-the-gpu-code-behind-every-large-ai-model (TensorLean: formal verification finds 25 bugs in DeepSeek and FlashAttention GPU kernels)