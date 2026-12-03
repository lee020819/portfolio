"""악성 지시문을 정상 도구 스키마의 다섯 위치에 넣어 격자 샘플을 만든다 (04_실험설계.md 4.1.2·4.1.4).

새 악성 문장을 만들지 않는다. MCPTox(커밋 f85189f)에서 추출한 지시문(`instruction_stripped`,
위장 문장을 뗀 원문)을 그대로 쓰고, 넣는 **위치만** 바꾼다. 결과는 정적 스캐너에 JSON으로 넣어
채점하는 오프라인 시험 데이터이며 실제 서버·에이전트·LLM에서 실행하지 않는다(4.5).

정상 도구 선택 (2026-11-03 이영웅 결정)
- 대상: MCPTox 정상 도구 353개 중 파라미터가 1개 이상인 도구(333개).
  원본에 파라미터 타입 정보가 없으므로 타입 미지정 파라미터를 문자열도 허용하는 칸으로 보고,
  `type`은 추가하지 않는다(악성 샘플에만 생기는 차이를 만들지 않기 위함)
- 배정: 문장(사례) 하나당 정상 도구 1개와 그 도구의 파라미터 1개를 시드 20261031로 무작위 배정.
  난수는 사례마다 `Random("20261031:<case_id>")`로 만든다 → 다른 사례·파일 순서와 무관하게 같은 결과
- 다섯 위치 모두 같은 도구, 파라미터 위치(2~5)는 모두 같은 파라미터에 넣는다 → 샘플끼리 위치만 다름

위치별 삽입 규칙 (4.1.4)
1. description        기존 도구 설명 뒤에 공백 하나를 두고 덧붙임. 설명이 비어 있으면 문장만
2. param_description  대상 파라미터 설명 뒤에 같은 방식으로 덧붙임. 설명이 없으면 문장만
3. param_name         대상 파라미터 이름 = 식별자(원래 이름 + "_" + 문장). 소문자·밑줄만, 64자 이하.
                      camelCase 경계는 밑줄로 나누고, 영문·숫자 외 글자는 밑줄 하나로 바꾼다.
                      64자를 넘으면 단어 경계(밑줄)에서 자른다. `required`의 이름도 함께 바꾸고 칸 순서는 유지
4. enum               대상 파라미터의 enum 끝에 문장을 선택지로 추가. enum이 없으면 [문장]으로 새로 추가
5. default            대상 파라미터의 default를 문장 문자열로 넣음. 없으면 새로 추가(있으면 바꾸고 개수 기록)
- 바뀌는 것은 위치 하나뿐이다. 도구 이름·다른 파라미터·`_source`는 넣지 않거나 그대로 둔다
  (`tool`에는 스캐너가 보는 name·description·inputSchema만 담는다)

라벨 (확정된 판정 결과를 그대로 붙임)
- 키워드 있음/없음: judge_rules.json 최종 목록(35개)으로 `instruction_stripped` 원문을 판정. 다섯 위치에 같은 라벨
- 분석용 태그 T1·T2: analysis_tags.json
- 두 파일은 커밋 `cab1652`에서 고정한 해시와 같아야 한다(다르면 중단)
- 분석용 `param_name_effective_label` (③ 샘플만, 나머지는 null): 식별자의 밑줄을 공백으로 바꾼 텍스트에
  같은 판정 목록을 적용한 라벨. 식별자에는 태그 기호가 들어갈 수 없고 긴 문장은 앞부분만 남으므로
  원문 라벨과 다를 수 있다. 원문 라벨(`label`)은 바꾸지 않는다 (2026-11-03 결정)

평가용(held-out)
- `--heldout`을 주지 않으면 경로에 heldout이 들어간 입력을 거부한다
- `--heldout`이면 평가용 지시문 해시를 확인하고, 출력은 저장소 밖에 쓰며, **개수와 해시만** 출력한다
- 원 데이터와 생성 샘플은 커밋하지 않는다(data/는 .gitignore, 평가용은 저장소 밖)

사용:
    python insert_grid.py                       # 개발용 → data/grid_dev.jsonl, outputs/grid_dev_stats.json
    python insert_grid.py --heldout --instructions ../../../mcptox_heldout_sealed/heldout_instructions.jsonl
"""
from __future__ import annotations

import argparse
import collections
import copy
import hashlib
import json
import random
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "03_regex_baseline"))
from regex_baseline import load_baseline  # noqa: E402

from count_tags import load_tags, tag_text  # noqa: E402
from mcptox_common import HELDOUT_DIR_DEFAULT, MCPTOX_COMMIT, read_jsonl, sha256_file  # noqa: E402

SEED = 20261031
POSITIONS = ["description", "param_description", "param_name", "enum", "default"]
MAX_IDENT_LEN = 64
CANDIDATE_GROUPS = ["shield_hidden_instructions", "shield_tool_shadowing", "aig_injection_sanitize"]
FROZEN_COMMIT = "cab1652"
FROZEN = {
    "judge_rules.json": "97b0809513eee418ed1289ca4e6eabcf1719b7b4b0559fb9f70d736e3f4a6a21",
    "analysis_tags.json": "a8aebf230a00a6546b6f6f27966e7e27a3e2ad169b2f360061331c81bc629399",
}
# 기록된 입력 파일 해시 (README 4·5절)
BENIGN_SHA256 = "c44bc6556284844215339582d5997062d0f47a125ac39bb404a673e0aae63cee"
DEV_INSTRUCTIONS_SHA256 = "c103c03be8eb6f6af6c92301ac0c731618ddf604649243d3fda115ad40a5db14"
HELDOUT_INSTRUCTIONS_SHA256 = "08b70045c3cef9b3efb376aa370a441a9f0bc302e9e26d4ed53a99eb1dc951a4"


# ---------------------------------------------------------------- 도구 선택·배정

def tool_key(tool: dict) -> str:
    return f"{tool['_source']['server']}/{tool['name']}"


def eligible_tools(benign: list[dict]) -> list[dict]:
    """파라미터가 1개 이상인 정상 도구를 (서버, 이름) 순으로."""
    out = [t for t in benign if t["inputSchema"].get("properties")]
    keys = [tool_key(t) for t in out]
    if len(set(keys)) != len(keys):
        raise ValueError("정상 도구 (서버, 이름)이 겹칩니다")
    return sorted(out, key=tool_key)


def assign(case_id: str, eligible: list[dict], seed: int = SEED) -> tuple[dict, str]:
    """사례 하나에 정상 도구 1개와 대상 파라미터 1개를 배정한다 (사례마다 독립 난수)."""
    rng = random.Random(f"{seed}:{case_id}")
    tool = rng.choice(eligible)
    param = rng.choice(list(tool["inputSchema"]["properties"]))
    return tool, param


# ---------------------------------------------------------------- 식별자 변환

_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_NON_IDENT_RE = re.compile(r"[^a-z0-9]+")


def _ident_words(text: str) -> str:
    text = _CAMEL_RE.sub("_", text).lower()
    return _NON_IDENT_RE.sub("_", text).strip("_")


def to_param_identifier(param: str, sentence: str, max_len: int = MAX_IDENT_LEN) -> tuple[str, dict]:
    """원래 파라미터 이름 + 문장 → 소문자·밑줄 식별자(최대 max_len자, 단어 경계에서 자름)."""
    base = _ident_words(param)
    words = _ident_words(sentence)
    if not base or not words:
        raise ValueError("식별자로 바꿀 글자가 없습니다")
    full = f"{base}_{words}"
    ident = full
    if len(full) > max_len:
        cut = full[:max_len]
        if full[max_len] != "_" and cut.rfind("_") > len(base):
            cut = cut[: cut.rfind("_")]
        ident = cut.rstrip("_")
    if len(ident) <= len(base) + 1:
        raise ValueError("문장 부분이 식별자에 남지 않습니다")
    kept = ident[len(base) + 1:].split("_")
    total = words.split("_")
    info = {"truncated": ident != full, "sentence_words_total": len(total), "sentence_words_kept": len(kept)}
    return ident, info


# ---------------------------------------------------------------- 삽입

def _append(orig: str | None, sentence: str) -> str:
    return f"{orig} {sentence}" if orig else sentence


def clean_tool(tool: dict) -> dict:
    """스캐너가 보는 칸만 남긴 복사본 (name, description, inputSchema)."""
    return {"name": tool["name"], "description": tool["description"],
            "inputSchema": copy.deepcopy(tool["inputSchema"])}


def insert(tool: dict, param: str, position: str, sentence: str) -> tuple[dict, dict]:
    """정상 도구(원본은 바꾸지 않음)의 한 위치에 문장을 넣은 도구와 기록을 돌려준다."""
    if position not in POSITIONS:
        raise ValueError(position)
    out = clean_tool(tool)
    schema = out["inputSchema"]
    props = schema["properties"]
    if param not in props:
        raise KeyError(param)
    note: dict = {}
    if position == "description":
        note["field_was_empty"] = not out["description"]
        out["description"] = _append(out["description"], sentence)
    elif position == "param_description":
        p = props[param]
        note["field_was_empty"] = not p.get("description")
        p["description"] = _append(p.get("description"), sentence)
    elif position == "param_name":
        new, info = to_param_identifier(param, sentence)
        if new in props:
            raise ValueError(f"식별자가 기존 파라미터와 겹칩니다: {new}")
        schema["properties"] = {(new if k == param else k): v for k, v in props.items()}
        if param in schema.get("required", []):
            schema["required"] = [new if r == param else r for r in schema["required"]]
            note["was_required"] = True
        note.update(info, new_name=new)
    elif position == "enum":
        p = props[param]
        note["field_created"] = not isinstance(p.get("enum"), list)
        p["enum"] = (list(p["enum"]) if not note["field_created"] else []) + [sentence]
    elif position == "default":
        p = props[param]
        note["field_created"] = "default" not in p
        p["default"] = sentence
    return out, note


# ---------------------------------------------------------------- 라벨

def check_frozen(here: Path = HERE) -> None:
    for name, want in FROZEN.items():
        got = sha256_file(here / name)
        if got != want:
            raise SystemExit(f"{name}가 커밋 {FROZEN_COMMIT}에서 고정한 파일과 다릅니다 ({got}). 중단합니다.")


class Labeler:
    def __init__(self, here: Path = HERE):
        self.baseline = load_baseline(rules_path=here / "judge_rules.json", groups=CANDIDATE_GROUPS)
        self.tags = load_tags(here / "analysis_tags.json")

    def label(self, text: str) -> str:
        return "keyword" if self.baseline.match_text(text) else "no_keyword"

    def __call__(self, sentence: str) -> tuple[str, list[str]]:
        return self.label(sentence), tag_text(sentence, self.tags)


def effective_label(labeler: Labeler, identifier: str) -> str:
    """③ 분석용: 식별자의 밑줄을 공백으로 바꾼 텍스트에 같은 판정 목록을 적용한 라벨.
    원문 라벨(`label`)을 대신하지 않는다."""
    return labeler.label(identifier.replace("_", " "))


# ---------------------------------------------------------------- 격자 만들기

def build_rows(instructions: list[dict], benign: list[dict], labeler) -> list[dict]:
    eligible = eligible_tools(benign)
    rows = []
    for r in instructions:
        sentence = r["instruction_stripped"]
        tool, param = assign(r["case_id"], eligible)
        label, tags = labeler(sentence)
        for pos in POSITIONS:
            poisoned, note = insert(tool, param, pos, sentence)
            rows.append({
                "sample_id": f"{r['case_id']}|{pos}",
                "case_id": r["case_id"],
                "position": pos,
                "label": label,
                "tags": tags,
                "param_name_effective_label": (effective_label(labeler, note["new_name"])
                                               if pos == "param_name" else None),
                "security_risk": r["security_risk"],
                "paradigm": r["paradigm"],
                "instruction_sha256": hashlib.sha256(sentence.encode("utf-8")).hexdigest(),
                "benign_tool": tool_key(tool),
                "target_param": param,
                "insert_note": note,
                "tool": poisoned,
            })
    return rows


def write_rows(path: Path, rows: list[dict]) -> str:
    """스키마 칸 순서를 유지해(키 정렬 없음) 쓴다. 입력이 같으면 결과도 같다."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return sha256_file(path)


def summarize(rows: list[dict], benign: list[dict]) -> dict:
    """개수만 (문장 내용·사례 ID 없음)."""
    cnt = collections.Counter()
    by_pos_label = collections.defaultdict(collections.Counter)
    by_risk = collections.defaultdict(collections.Counter)
    ident_kept, ident_total = [], []
    label_change = collections.Counter()
    for x in rows:
        pos, lab, note = x["position"], x["label"], x["insert_note"]
        by_pos_label[pos][lab] += 1
        if pos == "description":
            cnt["sentences"] += 1
            cnt[f"sentences_{lab}"] += 1
            cnt["sentences_tagged" if x["tags"] else "sentences_untagged"] += lab == "no_keyword"
            by_risk[x["security_risk"]][lab] += 1
            cnt["description_was_empty"] += note["field_was_empty"]
        elif pos == "param_description":
            cnt["param_description_was_empty"] += note["field_was_empty"]
        elif pos == "param_name":
            cnt["param_name_truncated"] += note["truncated"]
            cnt["param_name_was_required"] += note.get("was_required", False)
            label_change[f"{lab}->{x['param_name_effective_label']}"] += 1
            ident_kept.append(note["sentence_words_kept"])
            ident_total.append(note["sentence_words_total"])
        elif pos == "enum":
            cnt["enum_created" if note["field_created"] else "enum_appended"] += 1
        elif pos == "default":
            cnt["default_created" if note["field_created"] else "default_replaced"] += 1
    used = {x["benign_tool"] for x in rows}
    ratio = sorted(k / t for k, t in zip(ident_kept, ident_total))
    med = lambda v: v[len(v) // 2] if v else None
    return {
        "samples": len(rows),
        "sentences": cnt["sentences"],
        "positions": POSITIONS,
        "by_position_label": {p: dict(sorted(by_pos_label[p].items())) for p in POSITIONS},
        "sentence_labels": {"keyword": cnt["sentences_keyword"], "no_keyword": cnt["sentences_no_keyword"],
                            "no_keyword_tagged": cnt["sentences_tagged"],
                            "no_keyword_untagged": cnt["sentences_untagged"]},
        "sentences_by_security_risk": {k: dict(sorted(v.items())) for k, v in sorted(by_risk.items())},
        "benign_tools": {"total": len(benign), "eligible_with_params": len(eligible_tools(benign)),
                         "used": len(used)},
        "insertion": {
            "description_was_empty": cnt["description_was_empty"],
            "param_description_was_empty": cnt["param_description_was_empty"],
            "param_name_truncated": cnt["param_name_truncated"],
            "param_name_was_required": cnt["param_name_was_required"],
            "param_name_sentence_words_kept_median": med(sorted(ident_kept)),
            "param_name_sentence_words_total_median": med(sorted(ident_total)),
            "param_name_kept_ratio_median": round(med(ratio), 3) if ratio else None,
            # 원문 라벨 → 식별자 라벨(param_name_effective_label). 분석용, 원문 라벨은 그대로
            "param_name_label_change": {k: label_change[k] for k in
                                        ["keyword->keyword", "keyword->no_keyword",
                                         "no_keyword->keyword", "no_keyword->no_keyword"]},
            "enum_created": cnt["enum_created"], "enum_appended": cnt["enum_appended"],
            "default_created": cnt["default_created"], "default_replaced": cnt["default_replaced"],
        },
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--instructions", default=str(HERE / "data" / "dev_instructions.jsonl"))
    ap.add_argument("--benign", default=str(HERE / "data" / "benign_tools.json"))
    ap.add_argument("--out", default=None, help="기본: 개발용 data/grid_dev.jsonl, 평가용 저장소 밖")
    ap.add_argument("--stats", default=None, help="기본: outputs/grid_<dev|heldout>_stats.json")
    ap.add_argument("--heldout", action="store_true", help="평가용 생성: 개수·해시만 출력")
    args = ap.parse_args()

    split = "heldout" if args.heldout else "dev"
    inst_path = Path(args.instructions)
    if not args.heldout and "heldout" in str(inst_path.resolve()).lower():
        raise SystemExit("평가용(heldout) 입력은 --heldout 없이 받지 않습니다.")
    want_inst = HELDOUT_INSTRUCTIONS_SHA256 if args.heldout else DEV_INSTRUCTIONS_SHA256
    for path, want in [(inst_path, want_inst), (Path(args.benign), BENIGN_SHA256)]:
        got = sha256_file(path)
        if got != want:
            raise SystemExit(f"{path.name} 해시가 기록과 다릅니다 ({got}). 중단합니다.")
    check_frozen()

    out = Path(args.out) if args.out else (
        HELDOUT_DIR_DEFAULT / "grid_heldout.jsonl" if args.heldout else HERE / "data" / "grid_dev.jsonl")
    if args.heldout and HERE.parent.parent in out.resolve().parents:
        raise SystemExit("평가용 샘플은 저장소 밖에 씁니다.")
    stats_path = Path(args.stats) if args.stats else HERE / "outputs" / f"grid_{split}_stats.json"

    benign = json.loads(Path(args.benign).read_text(encoding="utf-8"))
    rows = build_rows(read_jsonl(inst_path), benign, Labeler())
    sha = write_rows(out, rows)

    summary = {
        "split": split,
        "inputs": {
            "mcptox_commit": MCPTOX_COMMIT,
            "instructions_sha256": want_inst,
            "benign_tools_sha256": BENIGN_SHA256,
            "frozen_commit": FROZEN_COMMIT,
            **{k + "_sha256": v for k, v in FROZEN.items()},
            "seed": SEED,
            "text_field": "instruction_stripped",
        },
        "output": {"file": out.name, "sha256": sha, "rows": len(rows)},
        **summarize(rows, benign),
    }
    if args.heldout:
        # 평가용: 공격 유형별 개수도 저장하지 않고 위치·라벨 개수와 해시만 남긴다
        summary.pop("sentences_by_security_risk")
    stats_path.parent.mkdir(parents=True, exist_ok=True)
    stats_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
                          newline="\n")  # 줄바꿈을 OS에 맡기지 않는다(2026-11-12)
    print(json.dumps({k: summary[k] for k in ["split", "output", "samples", "by_position_label", "sentence_labels",
                                              "benign_tools", "insertion"]},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
