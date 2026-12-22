"""The Vela job: generate the data, train the ioc_extraction aLoRA on granite-4.1-8b, score it
against the same model prompted, against regex auto-extract and (round 2) against round 1's
adapter, and save the adapter in the Granite library layout on COS.

It ends by itself (signal.alarm), prints RESULT_JSON, then ADAPTER_READY <dir>, then serves
the run for a fetch window: the run as 4 MiB parts with SHA256SUMS on the pod's localhost
port 8000, for `oc port-forward` (oc exec and oc cp cut large files short). No token enters
the job: the base model is public.
"""

import signal

signal.alarm(170 * 60)

import json  # noqa: E402
import math  # noqa: E402
import os  # noqa: E402
import random  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

SRC = Path(__file__).resolve().parent
sys.path.insert(0, str(SRC))

import score  # noqa: E402

BASE = "ibm-granite/granite-4.1-8b"
REVISION = "1504002f650e656a0a3789d99574df12e3e94ed0"
NAME = "ioc_extraction"
OUT = Path(os.environ.get("RESULTS_DIR", "/cos/barha/runs/soar-ioc-extraction")) / os.environ.get("JOB_TIMESTAMP", "run")
SMOKE = os.environ.get("SMOKE") == "1"  # CPU plumbing run on a tiny random Granite, never for results
DEVICE = "cpu" if SMOKE else "cuda"
CFG = dict(r=32, alpha=64, dropout=0.05, lr=1.5e-4, epochs=1, micro=2, accum=8, max_len=1536, warmup=20,
           train=int(os.environ.get("N_TRAIN", "6000")), eval_batch=16, max_new=640)
# Round 1's adapter, scored beside this one on the hand-labeled sets when it is on COS.
V1 = Path(os.environ.get("V1_ADAPTER", "/cos/barha/runs/soar-ioc-extraction/20261222_093715/library/"
                                       "ioc_extraction/granite-4.1-8b/alora"))
# The prompted base on round 1's unchanged test split is the same greedy run; skip it unless asked.
PROMPTED_TEST = os.environ.get("PROMPTED_TEST") == "1"

PROMPT = """You extract observables from security alerts for a SOAR playbook.
List every IP address, domain, URL, email address and file hash in the alert, each once, in order of first appearance.
Put in "iocs" the ones the attacker controls or produced, which the playbook should block, hunt and enrich: phishing
senders and their domains, phishing and malware URLs, command-and-control and exfiltration IPs and domains, attacker
source IPs, malware hashes. Put everything else in "other": the organization's own domains and addresses, private and
internal IPs, employees' addresses, legitimate services and vendors, reference links, known-good file hashes.
Refang values (hxxp -> http, [.] -> .), lowercase domains and email addresses. List a domain on its own only where the
alert writes it on its own, not because it is part of a URL or an address. Types: ip, domain, url, email, hash.
Answer with one JSON object and nothing else:
{"iocs": [{"type": "...", "value": "..."}], "other": [{"type": "...", "value": "..."}]}

Alert:
"""

IO_YAML = f"""name: {NAME}
model: ~
# An alert, email, log excerpt or report in; every observable out, split into the attacker's (iocs: block, hunt,
# enrich) and the rest (other: the organization's, employees', private, legitimate services, references). Values are
# refanged; a domain is listed on its own only where the text writes it on its own. User turn = the alert text only.
response_format: |
  {{"type": "object", "additionalProperties": false, "required": ["iocs", "other"],
   "properties": {{
    "iocs": {{"type": "array", "items": {{"type": "object", "additionalProperties": false, "required": ["type", "value"],
             "properties": {{"type": {{"enum": ["ip", "domain", "url", "email", "hash"]}}, "value": {{"type": "string"}}}}}}}},
    "other": {{"type": "array", "items": {{"type": "object", "additionalProperties": false, "required": ["type", "value"],
              "properties": {{"type": {{"enum": ["ip", "domain", "url", "email", "hash"]}}, "value": {{"type": "string"}}}}}}}}}}}}
transformations: ~
instruction: ~
parameters:
  temperature: 0.0
  max_completion_tokens: {CFG['max_new']}
sentence_boundaries: ~
"""


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def load(name):
    return [json.loads(x) for x in (SRC / "data" / f"{name}.jsonl").open()]


def main():
    started = time.time()
    subprocess.run([sys.executable, str(SRC / "generate.py"), "--out", str(SRC / "data"), "--train", str(CFG["train"])], check=True)
    subprocess.run([sys.executable, str(SRC / "handmade.py"), "--out", str(SRC / "data" / "handmade.jsonl")], check=True)
    subprocess.run([sys.executable, str(SRC / "handmade2.py"), "--out", str(SRC / "data" / "handmade2.jsonl")], check=True)
    shutil.copy(SRC / "portal.jsonl", SRC / "data" / "portal.jsonl")
    train, val, test, hand = load("train")[: CFG["train"]], load("validation"), load("test"), load("handmade")
    hand2, portal = load("handmade2"), load("portal")
    if SMOKE:
        train, val, test, hand, hand2, portal = train[:8], val[:4], test[:3], hand[:2], hand2[:2], portal[:2]
        CFG.update(warmup=1, eval_batch=2, max_new=24)

    import torch
    from peft import LoraConfig, get_peft_model
    from transformers import AutoModelForCausalLM, AutoTokenizer

    torch.manual_seed(724193)
    random.seed(724193)
    tok = AutoTokenizer.from_pretrained(BASE, revision=REVISION)
    if tok.pad_token_id is None:
        tok.pad_token = tok.eos_token
    inv = tok.encode("<|start_of_role|>assistant<|end_of_role|>", add_special_tokens=False)
    assert tok.decode(inv) == "<|start_of_role|>assistant<|end_of_role|>", inv
    log("invocation tokens", inv)

    def encode(row):
        user = [{"role": "user", "content": row["text"]}]
        ans = json.dumps(row["answer"], ensure_ascii=False)
        p = tok.apply_chat_template(user, add_generation_prompt=True, tokenize=True, return_dict=False)
        full = tok.apply_chat_template(user + [{"role": "assistant", "content": ans}], tokenize=True, return_dict=False)
        assert full[: len(p)] == p, "the prompt is not a prefix of prompt+answer"
        assert p[-len(inv):] == inv, "the invocation is not at the end of the prompt"
        if len(full) > CFG["max_len"]:
            raise ValueError(f"{row['id']} is {len(full)} tokens")  # never truncate
        return {"ids": full, "n_prompt": len(p)}

    tr, va = [encode(r) for r in train], [encode(r) for r in val]
    lens = sorted(len(x["ids"]) for x in tr)
    log(f"train {len(tr)} val {len(va)} test {len(test)} handmade {len(hand)}; tokens p50 {lens[len(lens)//2]} max {lens[-1]}")
    probe = tok.apply_chat_template([{"role": "user", "content": "x"}], add_generation_prompt=True, tokenize=False)
    log("prompt shape:", repr(probe[-160:]))

    if SMOKE:
        from transformers import AutoConfig
        c = AutoConfig.from_pretrained(BASE, revision=REVISION)
        c.update(dict(hidden_size=64, intermediate_size=128, num_hidden_layers=2, num_attention_heads=4, num_key_value_heads=2))
        model = AutoModelForCausalLM.from_config(c)
    else:
        model = AutoModelForCausalLM.from_pretrained(BASE, revision=REVISION, dtype=torch.bfloat16, attn_implementation="sdpa").to(DEVICE)
    model.config.use_cache = False
    peft_cfg = LoraConfig(task_type="CAUSAL_LM", r=CFG["r"], lora_alpha=CFG["alpha"], lora_dropout=CFG["dropout"], bias="none",
                          target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
                          alora_invocation_tokens=inv)
    model = get_peft_model(model, peft_cfg)
    trainable = [(n, p) for n, p in model.named_parameters() if p.requires_grad]
    assert trainable and all("lora_" in n for n, _ in trainable), "refusing to train base weights"
    log("trainable params", sum(p.numel() for _, p in trainable))

    def batch(rows):
        n = max(len(r["ids"]) for r in rows)
        ids = torch.full((len(rows), n), tok.pad_token_id)
        lab = torch.full((len(rows), n), -100)
        att = torch.zeros((len(rows), n), dtype=torch.long)
        for i, r in enumerate(rows):
            L = len(r["ids"])
            ids[i, :L] = torch.tensor(r["ids"])
            lab[i, r["n_prompt"]:L] = torch.tensor(r["ids"][r["n_prompt"]:])
            att[i, :L] = 1
        return ids.to(DEVICE), lab.to(DEVICE), att.to(DEVICE)

    # The labels mask the prompt and keep the answer, token for token.
    ids, lab, _ = batch([tr[0]])
    assert (lab[0, : tr[0]["n_prompt"]] == -100).all() and (lab[0, tr[0]["n_prompt"]:] == ids[0, tr[0]["n_prompt"]:]).all()

    opt = torch.optim.AdamW([p for _, p in trainable], lr=CFG["lr"], weight_decay=0.0)
    order = list(range(len(tr)))
    random.shuffle(order)
    micro = [order[i: i + CFG["micro"]] for i in range(0, len(order), CFG["micro"])]
    steps = math.ceil(len(micro) * CFG["epochs"] / CFG["accum"])
    sched = torch.optim.lr_scheduler.LambdaLR(opt, lambda s: min(1.0, (s + 1) / CFG["warmup"]) * 0.5 * (1 + math.cos(math.pi * min(s, steps) / steps)))

    def val_loss():
        model.eval()
        tot, n = 0.0, 0
        with torch.no_grad():
            for i in range(0, len(va), 4):
                ids, lab, att = batch(va[i: i + 4])
                out = model(input_ids=ids, attention_mask=att, labels=lab)
                k = int((lab[:, 1:] != -100).sum())
                tot += float(out.loss) * k
                n += k
        model.train()
        return tot / n

    log("val loss before", round(val_loss(), 4))
    model.train()
    t0, step, run = time.time(), 0, 0.0
    for k, mb in enumerate(micro):
        ids, lab, att = batch([tr[i] for i in mb])
        loss = model(input_ids=ids, attention_mask=att, labels=lab).loss / CFG["accum"]
        loss.backward()
        run += float(loss)
        if (k + 1) % CFG["accum"] == 0 or k == len(micro) - 1:
            torch.nn.utils.clip_grad_norm_([p for _, p in trainable], 1.0)
            opt.step()
            sched.step()
            opt.zero_grad(set_to_none=True)
            step += 1
            if step % 10 == 0:
                log(f"step {step}/{steps} loss {run / 10:.4f} lr {sched.get_last_lr()[0]:.2e} {time.time() - t0:.0f}s")
                run = 0.0
    train_s = time.time() - t0
    vl = val_loss()
    log("val loss after", round(vl, 4), "train seconds", round(train_s))

    # Save the library layout: <name>/granite-4.1-8b/alora/{adapter_config.json, adapter_model.safetensors, io.yaml}
    lib = OUT / "library" / NAME / "granite-4.1-8b" / "alora"
    lib.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(str(lib))
    (lib / "io.yaml").write_text(IO_YAML)
    for f in list(lib.iterdir()):
        if f.name not in ("adapter_config.json", "adapter_model.safetensors", "io.yaml"):
            shutil.rmtree(f) if f.is_dir() else f.unlink()
    cfg = json.loads((lib / "adapter_config.json").read_text())
    cfg["base_model_name_or_path"] = BASE
    (lib / "adapter_config.json").write_text(json.dumps(cfg, indent=2))
    log("saved", lib)

    # ── Evaluation: the adapter, the same model prompted, and regex auto-extract ──
    model.eval()
    model.config.use_cache = True
    tok.padding_side = "left"

    systems = [("adapter", "default"), ("prompted", None)]
    if V1.is_dir():
        try:
            model.load_adapter(str(V1), adapter_name="v1")
            systems.insert(1, ("v1", "v1"))
            log("loaded round 1's adapter from", V1)
        except Exception as error:  # still score this round's adapter
            log("couldn't load round 1's adapter:", repr(error)[:300])

    def generate(rows, prompted, name="default"):
        if not prompted:
            model.set_adapter(name)
        outs = []
        for i in range(0, len(rows), CFG["eval_batch"]):
            chunk = rows[i: i + CFG["eval_batch"]]
            texts = [tok.apply_chat_template([{"role": "user", "content": (PROMPT + r["text"]) if prompted else r["text"]}],
                                             add_generation_prompt=True, tokenize=False) for r in chunk]
            enc = tok(texts, return_tensors="pt", padding=True, add_special_tokens=False).to(DEVICE)
            with torch.no_grad():
                if prompted:
                    with model.disable_adapter():
                        g = model.generate(**enc, max_new_tokens=CFG["max_new"], do_sample=False, pad_token_id=tok.pad_token_id)
                else:
                    g = model.generate(**enc, max_new_tokens=CFG["max_new"], do_sample=False, pad_token_id=tok.pad_token_id)
            outs += tok.batch_decode(g[:, enc["input_ids"].shape[1]:], skip_special_tokens=True)
        return outs

    results, preds = {}, []
    for split, rows in (("portal", portal), ("handmade2", hand2), ("handmade", hand), ("test", test)):
        golds = [score.gold(r) for r in rows]
        res = {"regex": score.report([score.tally(score.regex_extract(r["text"]), g) for r, g in zip(rows, golds)], rows)}
        for system, name in systems:
            if split == "test" and (system == "v1" or (system == "prompted" and not PROMPTED_TEST)):
                continue  # round 1's results.json has both on this split
            t1 = time.time()
            outs = generate(rows, name is None, name or "default")
            res[system] = score.report([score.tally(score.parse(o), g) for o, g in zip(outs, golds)], rows)
            res[system]["seconds"] = round(time.time() - t1)
            log(split, system, json.dumps(res[system]["all"]))
            preds += [{"split": split, "system": system, "id": r["id"], "family": r["family"], "output": o}
                      for r, o in zip(rows, outs)]
        results[split] = res
        log(split, "regex", json.dumps(res["regex"]["all"]))

    meta = {"base": BASE, "revision": REVISION, "config": CFG, "invocation_tokens": inv, "val_loss": vl,
            "train_seconds": round(train_s), "total_seconds": round(time.time() - started),
            "data": {"train": len(tr), "validation": len(va), "test": len(test), "handmade": len(hand),
                     "handmade2": len(hand2), "portal": len(portal)}, "systems": [s for s, _ in systems]}
    (OUT / "results.json").write_text(json.dumps({"meta": meta, "results": results}, indent=2))
    with (OUT / "predictions.jsonl").open("w") as fh:
        for p in preds:
            fh.write(json.dumps(p, ensure_ascii=False) + "\n")
    for f in ("generate.py", "families2.py", "handmade.py", "handmade2.py", "portal.jsonl", "score.py", "job.py"):
        shutil.copy(SRC / f, OUT / f)
    brief = {s: {k: results[s][k]["all"] for k in results[s]} for s in results}
    print("RESULT_JSON " + json.dumps({"meta": meta, "results": brief}), flush=True)
    print(f"ADAPTER_READY {OUT}", flush=True)
    if not SMOKE:
        serve(OUT, int(os.environ.get("FETCH_WINDOW", "2400")))


def serve(run: Path, seconds: int) -> None:
    """The run as checksummed 4 MiB parts over HTTP on the pod's localhost, for a while."""
    parts = Path("/tmp/serve")
    shutil.rmtree(parts, ignore_errors=True)
    parts.mkdir()
    subprocess.run(["tar", "-cf", "/tmp/run.tar", "-C", str(run), "."], check=True)
    subprocess.run(["split", "-b", "4M", "-d", "-a", "3", "/tmp/run.tar", str(parts / "part.")], check=True)
    sums = subprocess.run("sha256sum part.*", shell=True, cwd=parts, check=True, capture_output=True, text=True).stdout
    (parts / "SHA256SUMS").write_text(sums)
    whole = subprocess.run(["sha256sum", "/tmp/run.tar"], check=True, capture_output=True, text=True).stdout.split()[0]
    (parts / "RUN.SHA256").write_text(f"{whole}  run.tar\n")
    log("FETCH_READY", len(sums.splitlines()), "parts, run.tar sha256", whole)
    subprocess.run(["timeout", str(seconds), sys.executable, "-m", "http.server", "8000", "--bind", "127.0.0.1"],
                   cwd=parts, check=False)


if __name__ == "__main__":
    main()
