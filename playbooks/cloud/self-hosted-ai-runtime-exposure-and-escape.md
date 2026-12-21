---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 26
single_source_claims: 26
uncited_claims: 0
confidence: medium
from_proposal: 20261206-090120.json
---

# Self-hosted AI runtimes: exposed Ollama and similar servers, and container escapes through local inference tooling

## When it applies
- Assessing internet-exposed AI or data-science services (Ollama on 11434; Jupyter, MLflow, JupyterHub, Streamlit and Grafana on 3000/5000/8000/8080/8501/8888). In one scan, more than 7,600 Ollama servers were unauthenticated and about 54% showed signs that a third party had already been in. [8986008a8812426e-cloud]
- The hosts are mostly rented VPSs (OVHcloud, Hetzner, Contabo, Oracle, Tencent, DigitalOcean) set up by developers outside IT asset inventories. [8986008a8812426e-cloud]
- Docker Desktop with Docker Model Runner (DMR), where a container can reach `model-runner.docker.internal`. [818a7b201aa40d45-cloud]

## Triage signals (Ollama)
- `/api/tags` lists models whose names contain raw `IP:port` registries (24% of hosts), free tunnels such as Cloudflare quick tunnels, ttl.sh, bore.pub or Pinggy (22%), the server's own IP as an inventory tag (712 hosts), or recurring markers (beacon, verify, probe, `-copy-test`). [8986008a8812426e-cloud]
- Base64 or hex segments in model names that decode to paths such as `/etc/shadow`, `/proc/self/environ`, `~/.ollama/id_ed25519`, the Ollama systemd unit or override.conf, AWS config, Oracle Cloud metadata, or `/etc/ld.so.preload`. These are Probllama (CVE-2024-37032) path-traversal attempts. [8986008a8812426e-cloud]
- `:cloud` models listed (79% of hosts). These mean the server is signed in to a paid ollama.com account, so anonymous users can run inference billed to the owner. [8986008a8812426e-cloud]
- Embedding models (nomic-embed-text, bge-m3) suggest a RAG pipeline with access to internal documents. Treat that as a data exposure, not just stolen compute. [8986008a8812426e-cloud]

## Investigation path (exposed Ollama)
1. **Approach from outside**: send read-only, unauthenticated GETs to `/api/tags` and the health endpoints on the ports listed above. Drop honeypots: identical fingerprints across many IPs, or several products answering on one port. [8986008a8812426e-cloud]
2. **Treat the model list as a log of visitors.** Parse each name for IPs, tunnel domains and encoded strings. Decode the Base64 and hex segments. Compare model creation timestamps with today: models left by strangers survived from June to November with nobody noticing. [8986008a8812426e-cloud]
3. **Version and impact**: check whether the version is older than the Probllama fix. Look for state-changing calls (`/api/pull`, `/api/create`, `/api/copy`, `/api/push`, `/api/delete`) in reverse-proxy, firewall or eBPF logs, because Ollama itself keeps no audit log. [8986008a8812426e-cloud]
4. **Persistence and credentials on the host**: file-integrity checks for `/etc/ld.so.preload`, new `/etc/systemd/system/` units and Ollama override.conf. Also check who has read `~/.ollama/id_ed25519`, and whether cloud keys in the environment were then used (CloudTrail and others). [8986008a8812426e-cloud]
5. **LLMjacking**: line up when new `:cloud` models appeared with ollama.com account usage or provider billing. See `playbooks/llmjacking-cloud-ai-service-abuse.md`. [8986008a8812426e-cloud]
6. **Adjacent exposure**: the same hosts often expose Jupyter (`/api/kernels`), MLflow or JupyterHub, so check those too. [8986008a8812426e-cloud]

## Investigation path (Docker Model Runner escape)
1. **Entry**: a POST from a container to `/engines/_configure` (or `/engines/llama.cpp/_configure`) carrying `runtime-flags` or `raw-runtime-flags`. These are passed unchanged as llama-server arguments on the host. CVE-2026-28400 / ZDI-26-150. [818a7b201aa40d45-cloud]
2. **File primitives**: `--grammar-file` and `--chat-template-file` read files, and `--log-file` writes them. `--override-kv`, `--verbose`, and GGUF metadata such as `general.name` reach the log unsanitised, which lets an attacker control what gets written. [818a7b201aa40d45-cloud]
3. **Sandbox scope**: macOS Seatbelt limits writes to `~/Library/Containers/com.docker.docker/Data`, which still includes Docker.raw and extension assets. Windows Job Objects add no filesystem limits beyond the user's own permissions. On Windows, a UNC `--log-file` path leaks the username and a Net-NTLMv2 hash over SMB. [818a7b201aa40d45-cloud]
4. **Code execution**: overwrite a Docker Extension's `index.html` with log content that contains JavaScript. That script calls `ddClient.docker.cli.exec`, which creates a privileged helper container that mounts the VM root and drops a binary. It then calls `ddClient.extension.host.cli.exec`, which runs the binary on the host. [818a7b201aa40d45-cloud]
5. **Other escapes**: on macOS, LaunchServices via `/usr/bin/open`, because the Seatbelt profile doesn't deny the launchservicesd Mach service (ZDI-26-451). On WSL2, a POST to `/run/host-services/backend.sock` `/app/settings` flips `onlyMarketPlaceExtensions` (ZDI-26-258). Pointing `--log-file` at Docker.raw destroys the VM disk. [818a7b201aa40d45-cloud]

## Detection ideas
- Run a scheduled `/api/tags` audit on your own Ollama fleet, matching the IP, tunnel, beacon and encoded-path patterns. [8986008a8812426e-cloud]
- Egress allowlist for Ollama: ollama.com plus internal registries. Alert on raw IPs with high ports and on tunnel domains. [8986008a8812426e-cloud]
- llama-server started with file flags pointing outside the models directory, or with UNC paths. llama-server making outbound SMB connections. llama-server writing extension assets. [818a7b201aa40d45-cloud]
- Docker CLI runs with `--privileged` or host mounts whose parent process is an Electron extension renderer. [818a7b201aa40d45-cloud]

## Pitfalls
- Being hosted on a cloud or VPS provider doesn't make a host benign or managed. Here those hosts were the victims, and the geographic clusters show where VPSs are cheap, not where attackers are. [8986008a8812426e-cloud]
- Only 0.3% of the findings used HTTPS. Assume credentials crossed the network in cleartext. [8986008a8812426e-cloud]
- Don't mix up the scenarios. A scan of exposed AI runtimes is an assessment of victim hosts, not a hunt for attacker infrastructure. [8986008a8812426e-cloud]
- The DMR attack works with clean models too: `--override-kv` controls the log content through the API alone. [818a7b201aa40d45-cloud]

## Sources
- 8986008a8812426e-cloud: https://www.rapid7.com/blog/post/tr-self-hosted-ai-renting-compute-exposed-servers
- 818a7b201aa40d45-cloud: https://www.thezdi.com/blog/2026/11/17/hostile-inference-exploiting-docker-model-runner-for-container-escapes
