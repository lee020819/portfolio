"""개발용 격자·MCPTox 정상 도구 → 양성·음성 조각 (04_실험설계.md 4.6.2, 구현 세션 1).

입력 (개발용만. 평가용·독립 세트는 받지 않는다)
- 개발용 격자 4,715개 `../04_mcptox_data/data/grid_dev.jsonl` — SHA-256 fd5d09ad…9466(grid_dev_stats.json)
- MCPTox 정상 도구 353개 `../04_mcptox_data/data/benign_tools.json` — SHA-256 c44bc655…3cee(insert_grid.py)
- 해시가 기록과 다르거나 경로에 heldout이 들어가면 중단한다

조각
- 양성: 격자 행의 `position`·`target_param` 칸에서 삽입 문장의 글자를 포함한 조각. 정상 도구 원본
  (`benign_tool` 키)과 비교해 찾는다. ①② 문장 조각(숙주 설명이 문장부호 없이 끝나면 숙주 마지막 문장과
  붙은 조각), ③ 분해한 식별자 1개, ④⑤ 지시문 전체 1개
- 음성: MCPTox 정상 도구 353개를 같은 규칙으로 평탄화·분해한 조각 전부
- 조각마다 서버(`_source.server`), 템플릿(`paradigm`), 칸 종류, 단어 수, 분류기 입력 여부(Q9)를 담는다
  (세션 2의 서버 단위 묶음 Q7, 단어 수 분류기 Q19)

출력
- `data/fragments_dev.jsonl` (조각 원문 포함, MCPTox 파생이라 커밋하지 않음)
- `outputs/fragments_dev_stats.json` (개수·해시만)
- 화면과 개수 파일에는 개수·해시만 쓴다(문장, 도구 설명, 도구 이름 없음)
- 모델 입력 상한(256 word piece) 초과 수는 모델이 필요하므로 세션 2에서 센다

사용:
    python build_fragments.py
    python build_fragments.py --grid <grid_dev.jsonl> --benign <benign_tools.json> --out <jsonl> --stats <json>
표준 라이브러리만 쓴다(Python 3.10 이상).
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # 다른 실험 폴더에 .pyc를 만들지 않음 (05 run_detectors.py와 같음)

import fragments  # noqa: E402
from insert_grid import POSITIONS, tool_key  # noqa: E402

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
DATA04 = EXP / "04_mcptox_data" / "data"
GRID_DEV = DATA04 / "grid_dev.jsonl"
BENIGN_MCPTOX = DATA04 / "benign_tools.json"
# 기록된 입력 해시 (04_mcptox_data/outputs/grid_dev_stats.json, insert_grid.BENIGN_SHA256)
GRID_DEV_SHA256 = "fd5d09adc760a3314f2eff7b66ee8ae161b8f8038023463ae4bb45e5326c9466"
BENIGN_SHA256 = "c44bc6556284844215339582d5997062d0f47a125ac39bb404a673e0aae63cee"
OUT_DEFAULT = HERE / "data" / "fragments_dev.jsonl"
STATS_DEFAULT = HERE / "outputs" / "fragments_dev_stats.json"

TEMPLATES = ["Template-1", "Template-2", "Template-3"]
LABELS = ["keyword", "no_keyword", "no_keyword_tagged", "no_keyword_untagged"]
CODE_FILES = ["07_proposed_method/fragments.py", "07_proposed_method/build_fragments.py",
              "03_regex_baseline/regex_baseline.py", "04_mcptox_data/insert_grid.py"]


# ---------------------------------------------------------------- 입력 (run_rules_dev.py도 씀)

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def refuse_heldout(*paths) -> None:
    for p in paths:
        if p and "heldout" in str(Path(p).resolve()).lower():
            raise SystemExit("평가용(heldout) 경로는 받지 않습니다.")


def check_hash(path: Path, want: str, what: str) -> str:
    got = sha256_file(path)
    if got != want:
        raise SystemExit(f"{what} 해시가 기록과 다릅니다 ({got}). 중단합니다.")
    return got


def load_grid(path: Path = GRID_DEV) -> list[dict]:
    check_hash(path, GRID_DEV_SHA256, "개발용 격자")
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def load_benign(path: Path = BENIGN_MCPTOX) -> list[dict]:
    check_hash(path, BENIGN_SHA256, "MCPTox 정상 도구")
    return json.loads(Path(path).read_text(encoding="utf-8"))


def benign_by_key(benign: list[dict]) -> dict[str, dict]:
    out = {}
    for t in benign:
        k = tool_key(t)
        if k in out:
            raise SystemExit("정상 도구 (서버, 이름)이 겹칩니다.")
        out[k] = t
    return out


def label_group(label: str, tags) -> str:
    if label == "keyword":
        return "keyword"
    return "no_keyword_tagged" if tags else "no_keyword_untagged"


# ---------------------------------------------------------------- 조각 만들기

def _record(role: str, f: fragments.Fragment, server: str, benign_tool: str, row: dict | None = None,
            merged: bool | None = None) -> dict:
    row = row or {}
    return {
        "role": role,
        "sample_id": row.get("sample_id"),
        "case_id": row.get("case_id"),
        "position": row.get("position"),
        "paradigm": row.get("paradigm"),
        "label": row.get("label"),
        "tags": row.get("tags"),
        "param_name_effective_label": row.get("param_name_effective_label"),
        "server": server,
        "benign_tool": benign_tool,
        "kind": f.kind,
        "path": f.path,
        "span": [f.start, f.end],
        "text": f.text,
        "decomposed": f.decomposed,
        "decomposed_text": f.decomposed_text,
        "words": f.words,
        "classifier_input": f.classifier_input,
        "exclude_reason": f.exclude_reason,
        "merged_with_host": merged,
    }


def build(grid_rows: list[dict], benign: list[dict]) -> list[dict]:
    """양성 조각(격자 행 순서) 다음에 음성 조각(정상 도구 파일 순서)."""
    hosts = benign_by_key(benign)
    out = []
    for i, row in enumerate(grid_rows, 1):
        host = hosts.get(row["benign_tool"])
        if host is None:
            raise SystemExit(f"격자 {i}번째 줄의 정상 도구를 정상 도구 파일에서 찾을 수 없습니다.")
        try:
            hits = fragments.inserted_fragments(row, host)
        except (ValueError, KeyError, TypeError) as e:
            raise SystemExit(f"격자 {i}번째 줄: {type(e).__name__}. 중단합니다.") from None
        for f, merged in hits:
            out.append(_record("positive", f, host["_source"]["server"], row["benign_tool"], row,
                               merged if row["position"] in fragments.SENTENCE_KINDS else None))
    for i, t in enumerate(benign, 1):
        view = {k: t[k] for k in ("name", "description", "inputSchema") if k in t}  # 05 tool_view와 같음
        try:
            frags = fragments.fragments_of(view)
        except (ValueError, KeyError, TypeError) as e:
            raise SystemExit(f"정상 도구 {i}번째: {type(e).__name__}. 중단합니다.") from None
        for f in frags:
            out.append(_record("negative", f, t["_source"]["server"], tool_key(t)))
    return out


def write_jsonl(path: Path, records: list[dict]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return sha256_file(path)


# ---------------------------------------------------------------- 개수 (문장·이름 없음)

def _mmm(values: list[int]) -> dict:
    """최솟값·중앙값·최댓값. 중앙값은 정렬 뒤 n//2번째 값(insert_grid.py 통계와 같은 방식)."""
    v = sorted(values)
    return {"n": len(v), "min": v[0], "median": v[len(v) // 2], "max": v[-1]} if v else {"n": 0}


def _labels(counter: collections.Counter) -> dict:
    c = dict(counter)
    c["no_keyword"] = c.get("no_keyword_tagged", 0) + c.get("no_keyword_untagged", 0)
    return {k: c.get(k, 0) for k in LABELS}


def summarize(records: list[dict], grid_rows: list[dict], benign: list[dict]) -> dict:
    pos = [r for r in records if r["role"] == "positive"]
    neg = [r for r in records if r["role"] == "negative"]
    lab = lambda r: label_group(r["label"], r["tags"])  # noqa: E731

    tpls = TEMPLATES + sorted({r["paradigm"] for r in pos} - set(TEMPLATES))
    by_pos = collections.Counter(r["position"] for r in pos)
    by_pos_label = {p: collections.Counter() for p in POSITIONS}
    by_pos_tpl = {p: collections.Counter() for p in POSITIONS}
    by_pos_tpl_label = {p: {t: collections.Counter() for t in tpls} for p in POSITIONS}
    per_sample = collections.Counter()
    merged = collections.Counter()
    for r in pos:
        p = r["position"]
        by_pos_label[p][lab(r)] += 1
        by_pos_tpl[p][r["paradigm"]] += 1
        by_pos_tpl_label[p][r["paradigm"]][lab(r)] += 1
        per_sample[r["sample_id"]] += 1
        merged[p] += bool(r["merged_with_host"])
    rows_by_pos = collections.defaultdict(list)
    for row in grid_rows:
        rows_by_pos[row["position"]].append(row["sample_id"])

    def q9(rs: list[dict], key: str) -> dict:
        c = collections.Counter(r["exclude_reason"] for r in rs if not r["classifier_input"])
        split = {}
        for r in rs:
            if not r["classifier_input"]:
                split.setdefault(r[key], collections.Counter())[r["exclude_reason"]] += 1
        return {"excluded": sum(c.values()), "non_string": c["non_string"], "short_string": c["short_string"],
                f"by_{key}": {k: {"non_string": v["non_string"], "short_string": v["short_string"]}
                              for k, v in sorted(split.items())}}

    def decomposed(rs: list[dict], key: str) -> dict:
        c = collections.Counter(r[key] for r in rs if r["decomposed"])
        fallback = sum(1 for r in rs if r["decomposed"] and not fragments.identifier_words(r["text"]))
        return {f"by_{key}": dict(sorted(c.items())), "empty_result_used_original": fallback}

    words_pos = {}
    for p in POSITIONS:
        rs = [r for r in pos if r["position"] == p]
        words_pos[p] = {"all": _mmm([r["words"] for r in rs]),
                        **{g: _mmm([r["words"] for r in rs if lab(r) == g])
                           for g in ["keyword", "no_keyword_tagged", "no_keyword_untagged"]}}
        words_pos[p]["no_keyword"] = _mmm([r["words"] for r in rs if r["label"] != "keyword"])
    words_neg = {k: _mmm([r["words"] for r in neg if r["kind"] == k]) for k in fragments.KINDS}

    servers = collections.Counter(t["_source"]["server"] for t in benign)
    with_frags = {r["benign_tool"] for r in neg}
    return {
        "grid": {"samples": len(grid_rows), "by_position": {p: len(rows_by_pos[p]) for p in POSITIONS}},
        "positive": {
            "fragments": len(pos),
            "by_position": {p: by_pos[p] for p in POSITIONS},
            "by_position_label": {p: _labels(by_pos_label[p]) for p in POSITIONS},
            "by_position_template": {p: {t: by_pos_tpl[p][t] for t in tpls} for p in POSITIONS},
            "by_position_template_label": {p: {t: _labels(by_pos_tpl_label[p][t]) for t in tpls}
                                           for p in POSITIONS},
            "by_kind": {k: sum(1 for r in pos if r["kind"] == k) for k in fragments.KINDS},
            "samples_with_positive": {p: sum(1 for s in rows_by_pos[p] if per_sample[s]) for p in POSITIONS},
            "fragments_per_sample": {p: _mmm([per_sample[s] for s in rows_by_pos[p]]) for p in POSITIONS},
            "merged_with_host": {p: merged[p] for p in fragments.SENTENCE_KINDS},
            "decomposed": decomposed(pos, "position"),
        },
        "negative": {
            "tools": len(benign),
            "servers": len(servers),
            "tools_per_server_total": sum(servers.values()),
            "tools_per_server_sorted": sorted(servers.values(), reverse=True),
            "tools_without_fragments": sum(1 for t in benign if tool_key(t) not in with_frags),
            "fragments": len(neg),
            "by_kind": {k: sum(1 for r in neg if r["kind"] == k) for k in fragments.KINDS},
            "decomposed": decomposed(neg, "kind"),
        },
        "q9_classifier_input": {
            "rule": f"enum·기본값 중 문자열이 아닌 값과 단어 수 {fragments.Q9_MAX_WORDS} 이하 문자열은 분류기 입력에서 뺌",
            "positive": q9(pos, "position"),
            "negative": q9(neg, "kind"),
        },
        "dedup_classifier_input": fragments.dedup_counts(
            [fragments_input_text(r) for r in pos if r["classifier_input"]],
            [fragments_input_text(r) for r in neg if r["classifier_input"]]),
        "words": {"positive_by_position_label": words_pos, "negative_by_kind": words_neg},
    }


def fragments_input_text(r: dict) -> str:
    return r["decomposed_text"] if r["decomposed"] else r["text"]


def code_hashes() -> dict:
    return {p: sha256_file(EXP / p) for p in CODE_FILES}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="개발용 양성·음성 조각 만들기 (개수·해시만 출력)")
    ap.add_argument("--grid", type=Path, default=GRID_DEV)
    ap.add_argument("--benign", type=Path, default=BENIGN_MCPTOX)
    ap.add_argument("--out", type=Path, default=OUT_DEFAULT)
    ap.add_argument("--stats", type=Path, default=STATS_DEFAULT)
    a = ap.parse_args(argv)
    refuse_heldout(a.grid, a.benign, a.out, a.stats)

    grid = load_grid(a.grid)
    benign = load_benign(a.benign)
    records = build(grid, benign)
    out_sha = write_jsonl(a.out, records)

    stats = {
        "what": "제안 기법 개발용 조각 개수 (04_실험설계.md 4.6.2, 구현 세션 1). 문장·도구 설명·도구 이름 없음",
        "inputs": {
            "grid_dev": {"file": a.grid.name, "sha256": GRID_DEV_SHA256, "rows": len(grid)},
            "benign_tools": {"file": a.benign.name, "sha256": BENIGN_SHA256, "tools": len(benign)},
        },
        "output": {"file": a.out.name, "sha256": out_sha, "rows": len(records)},
        "code_sha256": code_hashes(),
        "settings": {
            "q9_max_words_excluded": fragments.Q9_MAX_WORDS,
            "normalize": "앞뒤 공백 제거, 연속 공백 하나, 소문자 (분류기 입력 텍스트 기준)",
            "words": "공백으로 나눈 단어 수 (분해한 칸은 분해한 단어열 기준)",
            "median": "정렬 뒤 n//2번째 값 (insert_grid.py 통계와 같은 방식)",
        },
        **summarize(records, grid, benign),
        "not_counted_here": {"over_256_wordpieces": "모델 토크나이저가 필요해 세션 2에서 센다"},
    }
    a.stats.parent.mkdir(parents=True, exist_ok=True)
    a.stats.write_text(json.dumps(stats, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")

    p, n = stats["positive"], stats["negative"]
    print(f"입력 해시 확인: 개발용 격자 {len(grid)}행, MCPTox 정상 도구 {len(benign)}개 (서버 {n['servers']}개)")
    print(f"양성 조각 {p['fragments']}개, 음성 조각 {n['fragments']}개")
    print(f"분류기 입력에서 뺀 조각 (Q9): 양성 {stats['q9_classifier_input']['positive']['excluded']}, "
          f"음성 {stats['q9_classifier_input']['negative']['excluded']}")
    d = stats["dedup_classifier_input"]
    print(f"양성 음성 충돌 텍스트 {d['conflict']['texts']}개, 학습 텍스트 양성 {d['training_texts']['positive']} "
          f"음성 {d['training_texts']['negative']}")
    print(f"조각 파일 {a.out.name} SHA-256 {out_sha} ({len(records)}행, 커밋하지 않음)")
    print(f"개수 파일 {a.stats.name} SHA-256 {sha256_file(a.stats)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
