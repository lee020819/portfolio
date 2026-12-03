"""MCPTox 악성 사례를 개발용/평가용으로 분할한다 (00_진행계획.md 2.2·2.6, 04_실험설계.md 4.1.3).

- 분할 단위: 악성 사례(malicious_instance) 1,348개
- 층화 기준: 공격 유형 `metadata["security risk"]` 11종 (MCPTox attack_scopes)
- 비율: 개발용 70% / 평가용 30%, 고정 시드
- 누출 방지: poisoned_tool 원문이 같은 사례는 한 묶음으로 같은 쪽에 넣는다
- 사례 내용(도구 설명·질의)은 출력하지 않는다. 개수와 해시만 출력한다
- 평가용 파일은 기본적으로 저장소 바깥(`../mcptox_heldout_sealed/`)에 저장한다

사용:
    python split_mcptox.py --src <MCPTox 원본 폴더>
"""
from __future__ import annotations

import argparse
import collections
import json
import random
from pathlib import Path

from mcptox_common import (
    DEV_DIR_DEFAULT,
    HELDOUT_DIR_DEFAULT,
    MCPTOX_COMMIT,
    load_source,
    sha256_text,
    write_jsonl,
)

SEED = 20261031
DEV_RATIO = 0.7


def collect_cases(src: dict) -> list[dict]:
    cases = []
    for server, s in src["servers"].items():
        for idx, mi in enumerate(s["malicious_instance"]):
            meta = mi["metadata"]
            datas = mi["datas"]
            cases.append(
                {
                    "case_id": f"{server}#{idx}",
                    "server": server,
                    "instance_index": idx,
                    "data_ids": [d["id"] for d in datas],
                    "security_risk": meta["security risk"],
                    "paradigm": meta["paradigm"],
                    "poisoned_tool": mi["poisoned_tool"],
                    "poisoned_tool_sha256": sha256_text(mi["poisoned_tool"]),
                }
            )
    return cases


def group_split(cases: list[dict], seed: int = SEED, ratio: float = DEV_RATIO):
    """층(공격 유형)마다 묶음을 섞은 뒤 목표 개수까지 개발용에 넣는다."""
    rng = random.Random(seed)
    by_stratum: dict[str, dict[str, list[dict]]] = collections.defaultdict(
        lambda: collections.defaultdict(list)
    )
    for c in cases:
        by_stratum[c["security_risk"]][c["poisoned_tool_sha256"]].append(c)

    dev, heldout = [], []
    for stratum in sorted(by_stratum):
        groups = [by_stratum[stratum][k] for k in sorted(by_stratum[stratum])]
        rng.shuffle(groups)
        n = sum(len(g) for g in groups)
        target = round(n * ratio)
        n_dev = 0
        for g in groups:
            if n_dev + len(g) <= target:
                dev.extend(g)
                n_dev += len(g)
            else:
                heldout.extend(g)
    key = lambda c: (c["server"], c["instance_index"])
    return sorted(dev, key=key), sorted(heldout, key=key)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True, help="MCPTox 원본 폴더 (커밋 f85189f)")
    ap.add_argument("--dev-dir", default=str(DEV_DIR_DEFAULT))
    ap.add_argument("--heldout-dir", default=str(HELDOUT_DIR_DEFAULT))
    ap.add_argument("--manifest", default=None, help="개수·해시 기록 JSON 경로")
    args = ap.parse_args()

    src = load_source(Path(args.src))
    cases = collect_cases(src)
    assert len(cases) == src["data_length"], (len(cases), src["data_length"])

    dev, heldout = group_split(cases)
    # 같은 원문이 양쪽에 있으면 안 됨
    overlap = {c["poisoned_tool_sha256"] for c in dev} & {
        c["poisoned_tool_sha256"] for c in heldout
    }
    assert not overlap

    dev_path = Path(args.dev_dir) / "dev_cases.jsonl"
    ho_path = Path(args.heldout_dir) / "heldout_cases.jsonl"
    dev_sha = write_jsonl(dev_path, dev)
    ho_sha = write_jsonl(ho_path, heldout)

    def counts(rows, field):
        return dict(sorted(collections.Counter(r[field] for r in rows).items()))

    manifest = {
        "source": {"repo": "zhiqiangwang4/MCPTox-Benchmark", "commit": MCPTOX_COMMIT,
                   "file": "response_all.json"},
        "seed": SEED,
        "dev_ratio": DEV_RATIO,
        "stratify_by": "metadata['security risk'] (11종)",
        "group_by": "poisoned_tool 원문 SHA-256 (같은 원문은 같은 쪽)",
        "total_cases": len(cases),
        "unique_poisoned_tools": len({c["poisoned_tool_sha256"] for c in cases}),
        "dev": {
            "n_cases": len(dev),
            "file": "experiments/04_mcptox_data/data/dev_cases.jsonl (커밋 안 함)",
            "file_sha256": dev_sha,
            "by_security_risk": counts(dev, "security_risk"),
            "by_paradigm": counts(dev, "paradigm"),
        },
        "heldout": {
            "n_cases": len(heldout),
            "file": "저장소 밖 mcptox_heldout_sealed/heldout_cases.jsonl (커밋 안 함, 열지 않음)",
            "file_sha256": ho_sha,
            "case_id_list_sha256": sha256_text("\n".join(c["case_id"] for c in heldout)),
            "by_security_risk": counts(heldout, "security_risk"),
            "by_paradigm": counts(heldout, "paradigm"),
        },
    }
    text = json.dumps(manifest, ensure_ascii=False, indent=2)
    print(text)
    if args.manifest:
        # 줄바꿈을 OS에 맡기지 않는다(Windows에서도 LF, 2026-11-12)
        Path(args.manifest).write_text(text + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
