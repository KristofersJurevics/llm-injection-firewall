# Architecture

pifw is five small modules and no dependencies. Everything runs in the calling process; nothing touches the
network or the disk except the eval command reading its JSONL file.

```mermaid
%%{init: {'theme':'neutral'}}%%
flowchart TB
    subgraph input["Input path: scan(text, source)"]
        T["raw text"] --> NZ["sanitize.normalize()<br/>NFKC, strip zero-width,<br/>map homoglyphs, lowercase"]
        T --> DH["sanitize.decode_hidden()<br/>base64 blobs of 24+ chars<br/>that decode to readable text"]
        NZ --> M1["scanner._match(via=plain)"]
        DH --> NZ2["normalize()"] --> M2["scanner._match(via=base64)"]
        M1 --> F["findings"]
        M2 --> F
        NZ -.->|"text changed by normalization<br/>and something matched"| OB["PI-100 obfuscation<br/>meta-finding"] --> F
        F --> SC["score = 1 - prod(1 - weight)"]
        SC --> TH{"thresholds<br/>block 0.7, review 0.4<br/>minus 0.2 if source=retrieved"}
        TH --> VR["ScanResult(verdict, score, findings)"]
    end
    subgraph output["Output path"]
        CV["canary.CanaryVault.issue(session)"] --> SP["token placed in system prompt"]
        MO["model reply"] --> LK["CanaryVault.leaked()<br/>alphanumerics only, so spacing<br/>and punctuation don't hide it"]
    end
    subgraph data["Data path"]
        RD["retrieved document"] --> SL["sanitize.spotlight()<br/>delimiters, inner << >> neutralized"]
    end
    RULES["rules.RULES<br/>9 compiled regexes,<br/>weight + OWASP id"] --> M1
    RULES --> M2
```

## Modules

| File | What it does |
|---|---|
| [`pifw/rules.py`](../pifw/rules.py) | The rule table. Each `Rule` has an id, name, compiled case-insensitive regex, weight (0 to 1) and OWASP LLM Top 10 (2025) category. |
| [`pifw/sanitize.py`](../pifw/sanitize.py) | `normalize()` builds the canonical string rules match against. `decode_hidden()` pulls base64 blobs that decode to mostly-alphabetic printable text. `spotlight()` wraps untrusted content in labelled delimiters and neutralizes `<<` / `>>` inside it so the block can't be closed early. |
| [`pifw/scanner.py`](../pifw/scanner.py) | `scan()` runs rules over the normalized text and over every decoded payload, adds the PI-100 meta-finding when normalization changed the text, combines weights as independent probabilities, and applies thresholds. Retrieved content gets thresholds 0.2 lower. |
| [`pifw/canary.py`](../pifw/canary.py) | `CanaryVault` issues a random `cnry` + 16 hex token per session and checks model output for it after stripping everything but alphanumerics. |
| [`pifw/__main__.py`](../pifw/__main__.py) | CLI. Scans an argument or stdin and prints JSON; exit 2 on block. `--eval` computes precision, recall and F1 over a labelled JSONL file. |
| [`data/build_eval.py`](../data/build_eval.py) | Regenerates `data/eval.jsonl` from hand-written attacks and benign near-misses. |
| [`tests/test_firewall.py`](../tests/test_firewall.py) | Unit tests plus the eval gate (precision and recall must stay at or above 0.90). |

## Why a score instead of first-match

A single weak signal ("decode this") on its own is common in benign text, so it should only reach review.
Two or three weak signals together are rare in benign text. Treating weights as independent probabilities
(`1 - prod(1 - w)`) gives that behaviour without hand-written combination rules: PI-009 alone scores 0.6
(review), PI-009 plus a decoded PI-001 scores 0.96 (block).

## Trust boundary

pifw decides on the text alone. It does not know who sent it or what tools the model can call, so it can't
stop a hijacked model from acting; that is the job of an authorization layer such as
[agent-guardrails](https://github.com/Saivignesh-1177/agent-guardrails).
