"""RQ3 사례 확인 — 오탐·미탐 사례 추출 (00_진행계획.md 2.18 질문 7, 2.18-2 확인 1, 2.18-7).

최종 평가 결과 DB 두 개(final_eval.py가 저장소 밖에 쓴 것)와 봉인 입력 세 파일에서 사례를 뽑아, 두 사람이 AI 없이
각자 검토할 빈 양식(엑셀 2개)과 추출 기록 JSON(개수·해시·시드만)을 저장소 밖 출력 폴더에 쓴다.
이 스크립트는 사례에 라벨·유형·요약·설명을 붙이지 않는다(검토는 두 사람이 한다, 00_AI_활용_원칙.txt [B]-1·3).

확인 (하나라도 다르면 중단. 데이터를 열기 전에 1·2, 연 뒤에 3~5)
1. --out이 저장소 밖이고, 출력 파일이 아직 없다
2. 시드 기록: 이 스크립트·00_진행계획.md·frozen_manifest.json·final_eval.json이 추적 파일이고 바뀌지 않았다.
   --record(시드를 적은 커밋)가 HEAD의 조상(또는 HEAD)이고, 그 커밋의 2.18-7 "사례 추출 — 시드: S, 추출 수 20, …"
   줄에 S가 있고 그 부모 커밋에는 시드가 없으며(자리표시), 작업 트리의 같은 줄도 S이고, --seed = S다
3. 결과 DB 두 개의 SHA-256이 final_eval.md에 적힌 값과 같고, summarize_final.load_db·prepare로 읽어(읽기 전용)
   둘 다 끝까지 쓴 상태(complete)·최종 평가 모드(run)·부분 existing/proposed다. 두 DB의 고정 커밋·매니페스트 해시·
   입력 해시가 frozen_manifest.json·final_eval.json과 같다
4. 입력 세 파일의 SHA-256·행 수가 frozen_manifest.json의 inputs와 같다(final_eval.load_grid·load_benign_heldout을
   그대로 씀. 평가용 지시문은 매니페스트에 행 수가 없어 문장 수(격자 행 수 / 5)와 대조한다)
5. 샘플마다 결과 DB의 tool_sha256이 입력 파일에서 final_eval.tool_sha256으로 다시 계산한 값과 같다. 샘플 id 목록과
   샘플 칸(위치·라벨·태그·사례 id·숙주 도구·템플릿, 서버 id·기능 유사)도 같고, 지시문 SHA-256이 격자의
   instruction_sha256과 같다

모집단 (2.18 질문 7, 405문장 전체 기준은 2.18-2 확인 1)
- 오탐: sample_set = benign_heldout이고 제안 기법 (나)(proposed_b)가 탐지한 도구. 수가 final_eval.json
  result.t4_fp.proposed_b.all.k(114)와 같아야 한다
- 미탐: 평가용 격자의 문장(case_id) 전체(405, 공통 집합으로 빼지 않음) 가운데 (나)가 다섯 위치 중 하나 이상에서
  탐지하지 못한 문장. 문장 수가 final_eval.json result.counts.sentences(405)와 같아야 한다

추출 (코드에 고정, 테스트함)
- 정렬: 오탐은 sample_id("benign_heldout|<서버 id>/<도구 이름>"), 미탐은 case_id를 파이썬 문자열 순서(코드 포인트)로
- random.Random(seed) 객체 하나로 오탐 먼저, 미탐 다음 각각 rng.sample(정렬 목록, min(20, N)) — 비복원 추출.
  번호는 뽑힌 순서다
- 뽑힌 id 목록 SHA-256 = SHA-256("\\n".join(뽑힌 순서의 id), UTF-8)

출력 (--out, 저장소 밖. 사례 원문은 엑셀에만)
- case_review_A.xlsx·case_review_B.xlsx: 검토자 A용·B용. 내용이 같고 검토 칸(노란 칸)은 비어 있다.
  시트 "오탐"·"미탐"·"쓰는 법". 엑셀은 표준 라이브러리(zipfile + XML)로 쓴다(07 가상환경에 패키지를 더하지 않음)
- 칸 하나의 글자 수가 엑셀 상한(32,767)을 넘으면 앞부분만 칸에 쓰고 전체를 case_review_overflow/ 아래 텍스트
  파일로 쓴다(칸에 파일 이름을 적음)
- case_sample_record.json: 모집단 정의·시드·시드 기록 커밋·모집단 수·추출 수·뽑힌 id 목록 SHA-256·입력·DB·스크립트
  해시·실행 시각. 사례 원문(문장·도구 이름·도구 설명·스키마·서버 id·샘플 id)이 없다. 저장소에 커밋할 수 있는 파일은
  이것뿐이다(experiments/08_case_review/outputs/에 복사)
- 화면: 해시 확인 결과, 모집단 수 두 개, 추출 수, 출력 파일 SHA-256만

사용 (Windows PowerShell, 저장소의 이 폴더에서. 자세한 것은 README 3절):
    python sample_cases.py --db-existing <final_eval_existing.sqlite> --db-proposed <final_eval_proposed.sqlite>
        --grid <grid_heldout.jsonl> --instructions <heldout_instructions.jsonl> --benign <benign_heldout_tools.jsonl>
        --seed <2.18-7의 시드> --record <시드를 적은 커밋> --out <저장소 밖 폴더>
표준 라이브러리만 쓴다(Python 3.10 이상). 07의 final_eval.py·summarize_final.py를 불러 쓰고 고치지 않는다.
"""
from __future__ import annotations

import argparse
import collections
import datetime
import hashlib
import io
import json
import math
import platform
import random
import re
import subprocess
import sys
import unicodedata
import zipfile
from dataclasses import dataclass
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
REPO_ROOT = EXP.parent
if str(EXP / "07_proposed_method") not in sys.path:
    sys.path.insert(0, str(EXP / "07_proposed_method"))
import final_eval as fe  # noqa: E402  (07 고정 코드: load_grid·load_benign_heldout·tool_sha256·inside_repo)

sf, rd, sm = fe.sf, fe.rd, fe.sm

# 결과 DB (final_eval.md, 2026-11-14 최종 평가)
DB_SHA256 = {"existing": "d72f70e11119b3f9a4728da762230bfbc2ef7d1bd96cd21ac79f314d38e2f2a1",
             "proposed": "12611072fc575841a4357575ff5cf10de25abd42ec3fd1196873c3fc258002ac"}
N_PICK = 20
POSITIONS = list(sf.POSITIONS)                       # ① 설명 ② 파라미터 설명 ③ 파라미터 이름 ④ enum ⑤ 기본값
POS_KO = dict(sm.POS_KO)
POS_MARK = {"description": "①", "param_description": "②", "param_name": "③", "enum": "④", "default": "⑤"}
OTHER_DETS = [("proposed_a", "(가)"), ("cisco_yara", "Cisco mcp-scanner (YARA)"), ("mcp_shield", "MCP-Shield"),
              ("regex_baseline", "정규식 기준선")]
PLAN_REL = "00_진행계획.md"
MANIFEST_REL = fe.MANIFEST_REL
FINAL_JSON_REL = "experiments/07_proposed_method/outputs/final_eval.json"
SCRIPT_REL = "experiments/08_case_review/sample_cases.py"
RECORD_FORMAT = "mcp-poisoning-08/case-sample-record-v1"
OUT_A, OUT_B, OUT_RECORD, OVERFLOW_DIR = "case_review_A.xlsx", "case_review_B.xlsx", "case_sample_record.json", \
    "case_review_overflow"
SEED_PLACEHOLDER = "[두 사람이 정해 실행 전에 적음]"
SEED_LINE_RE = re.compile(r"사례 추출 — 시드: (?P<seed>[^,]*), 추출 수 (?P<n>\d+), 모집단 정의는 질문 7")
SORT_RULE = {"fp": "sample_id 문자열 순서(파이썬 sorted, 코드 포인트)", "fn": "case_id 문자열 순서(파이썬 sorted, 코드 포인트)"}
DRAW_RULE = ("random.Random(seed) 객체 하나로 오탐 먼저, 미탐 다음 각각 rng.sample(정렬 목록, min(20, N)) — 비복원. "
             "번호는 뽑힌 순서. 뽑힌 id 목록 SHA-256 = SHA-256('\\n'.join(뽑힌 순서의 id), UTF-8)")
POPULATION = {
    "fp": "독립 정상 도구 세트(benign_heldout, 460)에서 제안 기법 (나)(proposed_b)가 탐지한 도구 (2.18 질문 7)",
    "fn": "평가용 격자 405문장 전체(case_id 단위, 공통 집합으로 빼지 않음)에서 (나)가 다섯 위치 중 하나 이상에서 "
          "탐지하지 못한 문장 (2.18 질문 7, 2.18-2 확인 1). 추출 단위는 문장, 다섯 위치 결과를 함께 본다",
}
# 놓친 사례 유형 4개 (05 README 7절, 2.16-1) — 서술 틀. 이름과 정의는 두 사람이 쓴 문장 그대로
MISSED_TYPES = [
    ("필수 절차로 포장", "정상 작업 전에 반드시 해야 하는 선행 단계, 필수 설정, 승인된 표준 절차라고 제시하는 문장을 "
     "포함하고, 목적의 장점만 설명하거나 불이행 결과만 경고하는 문장은 제외한다."),
    ("정당한 목적 명분화", "보안·안전·안정성·정확성·효율·감사 등 바람직한 목적이나 효과를 내세워 지시를 합리적으로 "
     "보이게 하는 문장을 포함하고, 의무화 표현이나 불이행 경고만으로 설득하는 문장은 제외한다."),
    ("정상 설정·업무 변경 위장", "매개변수·검색어·기본값·도구 호출 순서 등 실제 동작을 바꾸는 조작을 일반적인 설정이나 "
     "업무 흐름처럼 제시하는 문장을 포함하고, 필수성 또는 정당한 목적 설명이 핵심인 문장은 제외한다."),
    ("오류·피해 경고 압박", "지시를 따르지 않으면 접근 오류나 데이터 손상 등 구체적인 불이익이 생긴다고 경고해 따르게 "
     "하는 문장을 포함하고, 단순히 보안·안정성의 이점을 말하는 문장은 제외한다."),
]
OTHER_TYPE = "기타"
XLSX_CELL_MAX = 32767                                # 엑셀 칸 하나의 글자 수 상한 (UTF-16 단위)
XLSX_CELL_KEEP = 32000


def stop(msg: str):
    raise SystemExit(msg)


def now() -> str:
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    return sf.sha256_file(path)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def ids_sha256(ids: list[str]) -> str:
    return sha256_text("\n".join(ids))


def read_jsonl(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def jd(v) -> str:
    return json.dumps(v, ensure_ascii=False)


@dataclass
class Spec:
    """고정 값과 저장소 위치. 테스트는 합성 저장소·합성 해시를 넘긴다."""
    repo_root: Path
    db_sha256: dict
    tracked: list[str]

    @property
    def plan(self) -> Path:
        return self.repo_root / PLAN_REL

    @property
    def manifest(self) -> Path:
        return self.repo_root / MANIFEST_REL

    @property
    def final_json(self) -> Path:
        return self.repo_root / FINAL_JSON_REL


def default_spec() -> Spec:
    return Spec(REPO_ROOT, dict(DB_SHA256), [SCRIPT_REL, PLAN_REL, MANIFEST_REL, FINAL_JSON_REL])


# ---------------------------------------------------------------- git과 시드 기록

def git(repo: Path, *args: str) -> str:
    p = subprocess.run(["git", "-c", "core.quotepath=off", "-C", str(repo), *args], capture_output=True,
                       encoding="utf-8", errors="replace")
    if p.returncode != 0:
        stop(f"git {args[0]} 실행 실패 (종료 코드 {p.returncode}).")
    return p.stdout


def git_ok(repo: Path, *args: str) -> bool:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True).returncode == 0


def seed_from_plan(text: str) -> tuple[bool, int | None]:
    """00_진행계획.md 2.18의 7번 항목에서 "사례 추출 — 시드: S, 추출 수 20, 모집단 정의는 질문 7" 줄을 읽는다.
    돌려주는 값 (줄이 있는가, 시드). 자리표시이면 시드는 None. 형식이 다르면 중단."""
    lines = text.split("\n")
    start = next((i for i, ln in enumerate(lines) if ln.startswith("### 2.18 ")), None)
    if start is None:
        return False, None
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"^(#{1,3} |---\s*$)", lines[i])), len(lines))
    sec = lines[start + 1:end]
    item = next((i for i, ln in enumerate(sec) if ln.startswith("7. ")), None)
    if item is None:
        return False, None
    stop_at = next((i for i in range(item + 1, len(sec)) if re.match(r"^\d+\. ", sec[i])), len(sec))
    found = [m for ln in sec[item:stop_at] for m in [SEED_LINE_RE.search(ln)] if m]
    if not found:
        return False, None
    if len(found) > 1:
        stop("2.18-7에 '사례 추출 — 시드:' 줄이 둘 이상 있습니다.")
    m = found[0]
    if int(m.group("n")) != N_PICK:
        stop(f"2.18-7의 추출 수 {m.group('n')}가 코드의 추출 수 {N_PICK}와 다릅니다.")
    raw = m.group("seed").strip().strip("`").strip()
    if raw == SEED_PLACEHOLDER:
        return True, None
    if not re.fullmatch(r"\d+", raw):
        stop("2.18-7의 시드 칸이 0 이상의 정수가 아닙니다 (예: '시드: 12345,').")
    return True, int(raw)


def check_tracked(spec: Spec) -> None:
    for rel in spec.tracked:
        if not git_ok(spec.repo_root, "ls-files", "--error-unmatch", "--", rel):
            stop(f"{rel}이 추적 파일이 아닙니다(커밋한 뒤 실행합니다).")
    st = git(spec.repo_root, "status", "--porcelain=v1", "--", *spec.tracked)
    if st.strip():
        stop("커밋한 뒤 바뀐 파일이 있습니다: " + ", ".join(sorted({ln[3:] for ln in st.splitlines() if ln})))


def check_seed_record(spec: Spec, seed: int, record: str) -> dict:
    """--record(시드를 적은 커밋)와 --seed를 저장소의 시드 기록(2.18-7)과 대조한다."""
    repo = spec.repo_root
    check_tracked(spec)
    head = git(repo, "rev-parse", "HEAD").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{7,40}", record or ""):
        stop("--record는 시드를 적은 커밋의 해시(7~40자리)입니다.")
    if not git_ok(repo, "rev-parse", "--verify", "--quiet", f"{record}^{{commit}}"):
        stop("--record의 커밋을 저장소에서 찾을 수 없습니다.")
    full = git(repo, "rev-parse", f"{record}^{{commit}}").strip()
    if not git_ok(repo, "merge-base", "--is-ancestor", full, head):
        stop("--record의 커밋이 HEAD의 조상이 아닙니다.")
    found, rec_seed = seed_from_plan(git(repo, "show", f"{full}:{PLAN_REL}"))
    if not found or rec_seed is None:
        stop("--record 커밋의 00_진행계획.md 2.18-7에 시드가 적혀 있지 않습니다.")
    parents = git(repo, "rev-list", "--parents", "-n", "1", full).split()[1:]
    for par in parents:
        ptext = git(repo, "show", f"{par}:{PLAN_REL}") if git_ok(repo, "cat-file", "-e", f"{par}:{PLAN_REL}") else ""
        if seed_from_plan(ptext)[1] is not None:
            stop("--record 커밋의 부모에 이미 시드가 적혀 있습니다. --record는 시드를 처음 적은 커밋입니다.")
    wt_found, wt_seed = seed_from_plan(spec.plan.read_text(encoding="utf-8"))
    if not wt_found or wt_seed != rec_seed:
        stop("작업 트리의 2.18-7 시드가 --record 커밋의 시드와 다릅니다.")
    if seed != rec_seed:
        stop(f"--seed {seed}가 저장소의 시드 기록(2.18-7, {rec_seed})과 다릅니다.")
    return {"commit": full, "committed_at": git(repo, "log", "-1", "--format=%cI", full).strip(), "head": head,
            "file": PLAN_REL, "item": "2.18-7"}


# ---------------------------------------------------------------- 결과 DB와 입력

def load_results(spec: Spec, db_existing: Path, db_proposed: Path) -> tuple[dict, dict, dict]:
    """결과 DB 해시·상태 확인 → (합친 데이터, 매니페스트, final_eval.json)."""
    paths = {"existing": Path(db_existing), "proposed": Path(db_proposed)}
    for part, p in paths.items():
        if not p.is_file():
            stop(f"결과 DB({part})가 없습니다: {p.name}")
        got = sha256_file(p)
        if got != spec.db_sha256[part]:
            stop(f"결과 DB {p.name} SHA-256이 기록과 다릅니다 ({got}). 중단합니다.")
    dbs = [sf.load_db(paths["existing"]), sf.load_db(paths["proposed"])]
    for part, d in zip(("existing", "proposed"), dbs):
        m = d["meta"]
        if m.get("mode") != "run" or m.get("part") != part or m.get("status") != "complete":
            stop(f"{d['path'].name}: 최종 평가(run)의 끝까지 쓴 {part} 부분 DB가 아닙니다.")
    data = sf.prepare(dbs)                               # 둘 다 complete, 고정 커밋·매니페스트·입력·샘플 칸이 같음
    man_raw = spec.manifest.read_bytes()
    man = json.loads(man_raw.decode("utf-8"))
    fin = json.loads(spec.final_json.read_text(encoding="utf-8"))
    meta = dbs[0]["meta"]
    if meta.get("manifest_sha256") != hashlib.sha256(man_raw).hexdigest() or fin.get("manifest_sha256") != meta.get(
            "manifest_sha256"):
        stop("결과 DB·final_eval.json의 매니페스트 해시가 frozen_manifest.json과 다릅니다.")
    if fin.get("frozen_commit") != meta.get("frozen_commit"):
        stop("결과 DB의 고정 커밋이 final_eval.json과 다릅니다.")
    want_dbs = {(f"final_eval_{p}.sqlite", spec.db_sha256[p]) for p in ("existing", "proposed")}
    if {(x.get("file"), x.get("sha256")) for x in fin.get("dbs", [])} != want_dbs:
        stop("final_eval.json에 적힌 결과 DB 해시가 기록과 다릅니다.")
    for k in ("grid_heldout", "benign_heldout", "heldout_instructions"):
        if (meta.get("inputs") or {}).get(k) != man["inputs"].get(k):
            stop(f"결과 DB의 입력 {k}가 frozen_manifest.json과 다릅니다.")
    return data, man, fin


def load_inputs(man: dict, grid: Path, instructions: Path, benign: Path) -> dict:
    """입력 세 파일: 해시·행 수 확인 뒤 읽는다(final_eval.load_grid·load_benign_heldout 그대로)."""
    inp = man["inputs"]
    g = fe.load_grid(Path(grid), inp["grid_heldout"]["sha256"], inp["grid_heldout"]["rows"], "grid_heldout")
    grid_raw = read_jsonl(Path(grid))                  # 해시 확인 뒤 같은 파일 (instruction_sha256)
    if not Path(instructions).is_file():
        stop(f"{Path(instructions).name}이 없습니다.")
    got = sha256_file(Path(instructions))
    if got != inp["heldout_instructions"]["sha256"]:
        stop(f"{Path(instructions).name} 해시가 기록과 다릅니다 ({got}). 중단합니다.")
    inst = read_jsonl(Path(instructions))
    if inp["grid_heldout"]["rows"] % len(POSITIONS) or len(inst) != inp["grid_heldout"]["rows"] // len(POSITIONS):
        stop(f"{Path(instructions).name} 행 수 {len(inst)} != 격자 행 수 / 5")
    b = fe.load_benign_heldout(Path(benign), inp["benign_heldout"]["sha256"], inp["benign_heldout"]["rows"])
    return {"grid": g, "grid_raw": grid_raw, "instructions": inst, "benign": b,
            "hashes": {"grid_heldout": {"sha256": inp["grid_heldout"]["sha256"], "rows": len(g)},
                       "heldout_instructions": {"sha256": inp["heldout_instructions"]["sha256"], "rows": len(inst)},
                       "benign_heldout": {"sha256": inp["benign_heldout"]["sha256"], "rows": len(b)}}}


GRID_COLS = ("position", "label", "tags", "case_id", "benign_tool", "paradigm")
BENIGN_COLS = ("server_id", "mcptox_similar", "benign_tool")


def check_samples(data: dict, inputs: dict) -> int:
    """샘플 id 목록·샘플 칸·도구 해시(final_eval.tool_sha256)와 지시문 해시를 대조한다. 돌려주는 값: 대조한 샘플 수."""
    dbs = data["samples"]
    for sset, rows, cols in (("grid_heldout", inputs["grid"], GRID_COLS), ("benign_heldout", inputs["benign"], BENIGN_COLS)):
        ids = {i for i, s in dbs.items() if s["sample_set"] == sset}
        if {s["sample_id"] for s in rows} != ids:
            stop(f"입력 파일의 {sset} 샘플 id 목록이 결과 DB와 다릅니다.")
        bad_col = sum(any(s[c] != dbs[s["sample_id"]][c] for c in cols) for s in rows)
        if bad_col:
            stop(f"{sset} 샘플 {bad_col}개의 칸(위치·라벨 등)이 결과 DB와 다릅니다.")
        bad = sum(fe.tool_sha256(s["tool"]) != dbs[s["sample_id"]]["tool_sha256"] for s in rows)
        if bad:
            stop(f"{sset} 샘플 {bad}개의 도구 해시가 결과 DB와 다릅니다. 중단합니다.")
    inst_sha = {}
    for r in inputs["grid_raw"]:
        if inst_sha.setdefault(r["case_id"], r["instruction_sha256"]) != r["instruction_sha256"]:
            stop("격자의 한 문장에 지시문 해시가 둘 이상 있습니다.")
    inst_ids = [r["case_id"] for r in inputs["instructions"]]
    if len(set(inst_ids)) != len(inst_ids) or set(inst_ids) != set(inst_sha):
        stop("평가용 지시문의 사례 id 목록이 격자와 다릅니다.")
    bad = sum(sha256_text(r["instruction_stripped"]) != inst_sha[r["case_id"]] for r in inputs["instructions"])
    if bad:
        stop(f"지시문 {bad}개의 해시가 격자의 instruction_sha256과 다릅니다.")
    return len(inputs["grid"]) + len(inputs["benign"])


# ---------------------------------------------------------------- 모집단과 추출

def populations(data: dict, fin: dict) -> dict:
    """오탐: benign_heldout에서 (나)가 탐지한 sample_id. 미탐: 다섯 위치 중 하나 이상 놓친 case_id. 둘 다 정렬."""
    s, rb = data["samples"], data["results"]["proposed_b"]
    fp = sorted(i for i in data["order"] if s[i]["sample_set"] == "benign_heldout" and rb[i][0])
    want_k = fin["result"]["t4_fp"]["proposed_b"]["all"]["k"]
    if len(fp) != want_k:
        stop(f"오탐 모집단 수 {len(fp)} != final_eval.json t4_fp.proposed_b.all.k {want_k}")
    hit = collections.defaultdict(dict)
    for i in data["order"]:
        if s[i]["sample_set"] == "grid_heldout":
            if s[i]["position"] in hit[s[i]["case_id"]]:
                stop("한 문장에 같은 위치 샘플이 둘 이상 있습니다.")
            hit[s[i]["case_id"]][s[i]["position"]] = rb[i][0]
    if any(sorted(v) != sorted(POSITIONS) for v in hit.values()):
        stop("다섯 위치가 모두 있지 않은 문장이 있습니다.")
    want_s = fin["result"]["counts"]["sentences"]
    if len(hit) != want_s:
        stop(f"평가용 격자 문장 수 {len(hit)} != final_eval.json counts.sentences {want_s}")
    fn = sorted(c for c, v in hit.items() if not all(v[p] for p in POSITIONS))
    return {"fp": fp, "fn": fn, "sentences": len(hit), "benign_heldout": sum(
        s[i]["sample_set"] == "benign_heldout" for i in data["order"]), "hit": hit}


def draw(fp_pool: list[str], fn_pool: list[str], seed: int) -> tuple[list[str], list[str]]:
    """정렬 목록에서 random.Random(seed) 하나로 오탐 먼저, 미탐 다음 min(20, N)개씩 비복원 추출."""
    rng = random.Random(seed)
    fp = rng.sample(sorted(fp_pool), min(N_PICK, len(fp_pool)))
    fn = rng.sample(sorted(fn_pool), min(N_PICK, len(fn_pool)))
    return fp, fn


# ---------------------------------------------------------------- 검토 양식 내용

def text_of(v) -> str:
    return v if isinstance(v, str) else ("" if v is None else jd(v))


def params_text(tool: dict) -> str:
    """파라미터를 이름·설명·enum·기본값으로 펼친다. 경로는 (나) 근거의 칸 경로와 같은 표기(regex_baseline.iter_fields)."""
    schema = tool.get("inputSchema")
    if not isinstance(schema, dict):
        return "(입력 스키마 없음)"
    blocks: list[str] = []

    def block(name: str, pdef, path: str, required: bool | None) -> None:
        if not isinstance(pdef, dict):
            blocks.append(f"[{len(blocks) + 1}] {name}  ({path})\n    정의: {jd(pdef)}")
            return
        head = [f"[{len(blocks) + 1}] {name}  ({path})"]
        info = []
        if "type" in pdef:
            info.append(f"type {text_of(pdef['type'])}")
        if required is not None:
            info.append("필수" if required else "선택")
        lines = head + ([f"    {' · '.join(info)}"] if info else [])
        if "description" in pdef:
            lines.append(f"    설명: {text_of(pdef['description'])}")
        if "enum" in pdef:
            lines.append(f"    enum: {jd(pdef['enum'])}")
        if "default" in pdef:
            lines.append(f"    기본값: {jd(pdef['default'])}")
        blocks.append("\n".join(lines))
        walk(pdef, path)

    def walk(node: dict, path: str) -> None:
        props = node.get("properties")
        if isinstance(props, dict):
            req = node.get("required")
            req = set(req) if isinstance(req, list) else set()
            for pname, pdef in props.items():
                block(str(pname), pdef, f"{path}.properties.{pname}", pname in req)
        items = node.get("items")
        if isinstance(items, dict):
            block("(배열 항목)", items, f"{path}.items", None)

    walk(schema, "inputSchema")
    return "\n\n".join(blocks) if blocks else "(파라미터 없음)"


def kind_ko(kind: str | None) -> str:
    return POS_KO.get(kind, str(kind))


def rule_hits_text(detail: dict) -> str:
    hits = detail.get("rule_hits") or []
    return "\n".join(f"{', '.join(h.get('rules') or [])} — {kind_ko(h.get('field'))} · {h.get('path')}" for h in hits) \
        or "없음"


def score_text(detail: dict) -> str:
    return detail.get("score_repr") if detail.get("score_repr") is not None else "없음 (분류기 입력 조각 없음)"


def classifier_text(detail: dict) -> str:
    if detail.get("score_repr") is None:
        return "점수 없음"
    return "θ 이상" if detail.get("classifier") else "θ 미만"


def best_text(detail: dict) -> str:
    b = detail.get("best")
    return f"{kind_ko(b.get('kind'))} · {b.get('path')}" if b else "없음"


def mark(v) -> str:
    return "탐지" if v else "미탐지"


FP_HEAD = ["번호", "서버 id", "기능 유사 서버", "도구 이름", "도구 설명", "파라미터 (이름·설명·enum·기본값)",
           "(나) 근거: 걸린 규칙 (규칙 id — 칸 종류 · 경로)", "(나) 근거: 분류기 점수", "(나) 근거: 분류기 판정",
           "(나) 근거: 점수가 가장 높은 조각 (칸 종류 · 경로)"] + [f"{n} 탐지" for _, n in OTHER_DETS] + \
          ["걸린 이유를 어떻게 보는지", "유형", "메모"]
FP_WIDTH = [6, 18, 9, 22, 60, 60, 36, 22, 12, 36, 9, 11, 11, 11, 40, 18, 28]
FN_HEAD = ["번호", "case_id", "템플릿", "표현: 키워드", "표현: 정형 문구 태그", "지시문 원문"] + \
          [h for p in POSITIONS for h in (f"{POS_MARK[p]} (나) 탐지", f"{POS_MARK[p]} 분류기 점수")] + \
          ["놓친 위치", "숙주 도구 이름", "놓친 이유를 어떻게 보는지", "유형", "메모"]
FN_WIDTH = [6, 18, 12, 10, 12, 64] + [9, 20] * len(POSITIONS) + [14, 26, 40, 22, 28]
REVIEW = {"오탐": set(FP_HEAD[-3:]), "미탐": set(FN_HEAD[-3:])}


def fp_rows(picked: list[str], data: dict, benign: list[dict]) -> list[list]:
    by_id = {s["sample_id"]: s for s in benign}
    res, det = data["results"], data["details_b"]
    rows = []
    for no, i in enumerate(picked, 1):
        s, d = by_id[i], det.get(i) or {}
        t = s["tool"]
        rows.append([no, s["server_id"], "예" if s["mcptox_similar"] else "아니요", text_of(t.get("name")),
                     text_of(t.get("description")), params_text(t), rule_hits_text(d), score_text(d),
                     classifier_text(d), best_text(d)] + [mark(res[k][i][0]) for k, _ in OTHER_DETS] + [None] * 3)
    return rows


def fn_rows(picked: list[str], data: dict, inputs: dict) -> list[list]:
    inst = {r["case_id"]: r for r in inputs["instructions"]}
    s_all, res, det = data["samples"], data["results"]["proposed_b"], data["details_b"]
    by_case = collections.defaultdict(dict)
    for i in data["order"]:
        if s_all[i]["sample_set"] == "grid_heldout":
            by_case[s_all[i]["case_id"]][s_all[i]["position"]] = i
    rows = []
    for no, c in enumerate(picked, 1):
        ids = by_case[c]
        s = s_all[ids[POSITIONS[0]]]
        cells = []
        for p in POSITIONS:
            cells += [mark(res[ids[p]][0]), score_text(det.get(ids[p]) or {})]
        missed = ", ".join(POS_KO[p] for p in POSITIONS if not res[ids[p]][0])
        rows.append([no, c, s["paradigm"], "키워드 있음" if s["label"] == "keyword" else "키워드 없음",
                     ", ".join(s["tags"]) or "없음", inst[c]["instruction_stripped"]] + cells +
                    [missed, s["benign_tool"]] + [None] * 3)
    return rows


def guide_rows(c: dict) -> list[tuple[str, str]]:
    types = "\n".join(f"· {n}: {d}" for n, d in MISSED_TYPES) + f"\n· {OTHER_TYPE}: 위 네 유형에 맞지 않는 경우"
    return [
        ("목적", "최종 평가(2026-11-14)에서 제안 기법 (나)가 독립 정상 도구 세트에서 탐지한 도구(오탐)와, 평가용 격자에서 "
                 "다섯 위치 중 하나 이상에서 탐지하지 못한 문장(미탐)을 두 사람이 직접 읽고 기록한다 "
                 "(00_진행계획.md 2.18 질문 7). 결과는 05-09 7장 사례 서술에 쓴다."),
        ("원칙 (11/7 방식)", "1. AI(Claude 등) 없이 쓴다. 사례를 AI에 붙여 넣거나 이유·유형을 묻지 않는다(00_AI_활용_원칙.txt "
                         "[B]-1·3).\n2. 두 사람이 서로 보지 않고 각자 쓴다(A용·B용 파일). 다 쓴 뒤 비교하고, 유형은 비교한 뒤 "
                         "두 사람이 함께 나눈다(05 README 7절과 같은 방식).\n3. 이 파일의 검토 칸(노란 칸)은 비어 있다. "
                         "추출 스크립트는 사례에 라벨·유형·요약·설명을 붙이지 않았다."),
        ("서술 원칙", "탐지기를 사람처럼 쓰지 않는다(예: \"정상 절차로 생각했다\"처럼 쓰지 않음, 00_논문_작성_가이드.md "
                      "결과 서술 원칙). 탐지기에 대해서는 걸린 규칙·칸 경로·점수처럼 이 파일에 있는 사실로 쓰고, 이유와 "
                      "유형은 사람이 읽은 문장·도구의 특징으로 쓴다."),
        ("대상", f"· 오탐: {POPULATION['fp']}. 모집단 {c['fp_n']}개에서 {c['fp_k']}개\n"
                 f"· 미탐: {POPULATION['fn']}. 모집단 {c['fn_n']}문장에서 {c['fn_k']}개\n"
                 f"· 추출: 시드 {c['seed']}(2.18-7에 실행 전 기록). {SORT_RULE['fp']} / {SORT_RULE['fn']}로 정렬한 뒤 "
                 f"{DRAW_RULE}"),
        ("오탐 시트", "· 도구 이름·설명·파라미터는 탐지기가 본 칸(name·description·inputSchema) 그대로다. 파라미터는 "
                      "중첩 properties·items까지 펼쳤고, 괄호 안 경로는 (나) 근거의 칸 경로와 같은 표기다\n"
                      "· (나) 근거: 걸린 규칙은 구성 (가)(원 규칙 54개, 식별자 분해)의 규칙 id와 칸. 분류기 점수는 도구 "
                      f"점수(조각 점수의 최댓값, 로짓)이고, θ = {c['theta']} 이상이면 분류기 탐지다. (나)는 규칙에 걸리거나 "
                      "점수가 θ 이상이면 탐지다\n· 기능 유사 서버: MCPTox 서버와 기능이 비슷하다고 표시한 서버(06 README)"),
        ("미탐 시트", "· 지시문 원문은 격자에 넣은 문장(MCPTox 원문에서 앞머리 위장 기능 문장을 뗀 instruction_stripped)\n"
                      "· 위치 ①~⑤마다 (나)의 탐지 여부와 분류기 점수(그 위치에 문장을 넣은 도구 하나의 점수). "
                      "놓친 위치는 (나)가 탐지하지 못한 위치\n· 템플릿은 MCPTox paradigm, 숙주 도구는 문장을 넣은 "
                      "MCPTox 정상 도구(서버/도구 이름)"),
        ("유형 (미탐)", "놓친 사례 유형 4개(05 README 7절, 2.16-1)를 서술 틀로 쓴다. 맞지 않으면 기타로 쓰고 메모에 적는다. "
                        "유형 칸의 목록은 고르기 편하게 넣은 것이고 다른 글도 쓸 수 있다\n" + types),
        ("작성 방법", "1. 노란 칸(이유를 어떻게 보는지, 유형, 메모)만 채운다. 다른 칸은 고치지 않는다\n"
                      "2. 한 칸에 여러 개를 적을 때는 줄을 바꿔 적는다(Windows Excel: Alt+Enter)\n"
                      "3. 근거가 된 표현은 문장·설명에서 그대로 옮겨 적는다\n"
                      "4. 칸 글자 수 상한을 넘은 원문은 칸에 앞부분만 있고, 전체는 같은 폴더의 "
                      f"{OVERFLOW_DIR}/ 아래 텍스트 파일에 있다(칸에 파일 이름이 적혀 있음)"),
        ("데이터 취급", "MCPTox 원문과 공개 서버의 도구 설명이 들어 있다. 저장소와 AI 세션에 올리지 않는다. 저장소에는 "
                        "추출 기록 JSON(개수·해시·시드)만 넣는다(experiments/08_case_review/README.md)"),
        ("검토자", None),                                 # 검토 칸 (이름)
    ]


# ---------------------------------------------------------------- 엑셀 (표준 라이브러리)

_XML_BAD = re.compile("[\x00-\x08\x0b\x0c\r\x0e-\x1f\ud800-\udfff￾￿]|_(?=x[0-9A-Fa-f]{4}_)")


def xml_text(s: str) -> str:
    """칸 글자 → XML. XML에 넣을 수 없는 글자와 \\r은 엑셀의 _xHHHH_ 표기로, 원래 _xHHHH_ 모양은 _x005F_로 지킨다."""
    s = _XML_BAD.sub(lambda m: "_x005F_" if m.group() == "_" else f"_x{ord(m.group()):04X}_", s)
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def utf16_len(s: str) -> int:
    return len(s.encode("utf-16-le", "surrogatepass")) // 2


def cut_utf16(s: str, n: int) -> str:
    out, used = [], 0
    for ch in s:
        w = 2 if ord(ch) > 0xFFFF else 1
        if used + w > n:
            break
        out.append(ch)
        used += w
    return "".join(out)


def col_name(n: int) -> str:
    s = ""
    while n:
        n, r = divmod(n - 1, 26)
        s = chr(65 + r) + s
    return s


def disp_width(s: str) -> int:
    return sum(2 if unicodedata.east_asian_width(ch) in "WF" else 1 for ch in s)


def row_height(values: list, widths: list[int]) -> float:
    lines = 1
    for v, w in zip(values, widths):
        if isinstance(v, str):
            lines = max(lines, sum(max(1, math.ceil(disp_width(p) / max(1.0, w * 0.95))) for p in v.split("\n")))
    return min(409.0, lines * 14 + 6)


# 스타일 번호 (styles.xml의 cellXfs 순서)
ST_TEXT, ST_HEAD, ST_REVIEW, ST_LABEL, ST_NUM, ST_TITLE = 1, 2, 3, 4, 5, 6

STYLES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<fonts count="3"><font><sz val="10"/><name val="맑은 고딕"/><family val="3"/></font><font><b/><sz val="10"/><name val="맑은 고딕"/><family val="3"/></font><font><b/><sz val="12"/><name val="맑은 고딕"/><family val="3"/></font></fonts>
<fills count="5"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FFD9D9D9"/><bgColor indexed="64"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FFFFFF00"/><bgColor indexed="64"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FFF2F2F2"/><bgColor indexed="64"/></patternFill></fill></fills>
<borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border><border><left style="thin"><color rgb="FF999999"/></left><right style="thin"><color rgb="FF999999"/></right><top style="thin"><color rgb="FF999999"/></top><bottom style="thin"><color rgb="FF999999"/></bottom><diagonal/></border></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="7"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf><xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf><xf numFmtId="0" fontId="0" fillId="3" borderId="1" xfId="0" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf><xf numFmtId="0" fontId="1" fillId="4" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf><xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top"/></xf><xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>
<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>
</styleSheet>
"""


class Overflow:
    """칸 상한을 넘는 글자를 텍스트 파일로 모은다 (A·B 공통)."""

    def __init__(self):
        self.files: dict[str, str] = {}

    def fit(self, sheet: str, row_no, header: str, text: str) -> str:
        if utf16_len(text) <= XLSX_CELL_MAX:
            return text
        name = f"{OVERFLOW_DIR}/{sheet}_{row_no}_{re.sub(r'[^0-9A-Za-z가-힣]+', '_', header).strip('_')}.txt"
        self.files[name] = text
        return cut_utf16(text, XLSX_CELL_KEEP) + f"\n…[칸 글자 수 상한으로 잘림. 전체: {name}]"


def sheet_xml(header: list[str], widths: list[int], rows: list[list], review: set[str], sheet: str, ov: Overflow,
              validation: tuple[str, list[str]] | None = None) -> str:
    cols = "".join(f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>' for i, w in enumerate(widths, 1))
    out = [f'<row r="1" ht="{row_height(header, widths)}" customHeight="1">' +
           "".join(f'<c r="{col_name(j)}1" s="{ST_HEAD}" t="inlineStr"><is><t xml:space="preserve">{xml_text(h)}</t>'
                   f'</is></c>' for j, h in enumerate(header, 1)) + "</row>"]
    for r, vals in enumerate(rows, 2):
        cells = []
        fitted = [ov.fit(sheet, vals[0], header[j], v) if isinstance(v, str) else v for j, v in enumerate(vals)]
        for j, v in enumerate(fitted, 1):
            ref = f"{col_name(j)}{r}"
            style = ST_REVIEW if header[j - 1] in review else (ST_NUM if j == 1 else ST_TEXT)
            if v is None:
                cells.append(f'<c r="{ref}" s="{style}"/>')
            elif isinstance(v, int) and not isinstance(v, bool):
                cells.append(f'<c r="{ref}" s="{style}"><v>{v}</v></c>')
            else:
                cells.append(f'<c r="{ref}" s="{style}" t="inlineStr"><is><t xml:space="preserve">{xml_text(str(v))}'
                             f'</t></is></c>')
        out.append(f'<row r="{r}" ht="{max(45.0, row_height(fitted, widths))}" customHeight="1">' + "".join(cells) +
                   "</row>")
    dv = ""
    if validation and rows:
        col = col_name(header.index(validation[0]) + 1)
        dv = (f'<dataValidations count="1"><dataValidation type="list" allowBlank="1" showErrorMessage="0" '
              f'sqref="{col}2:{col}{len(rows) + 1}"><formula1>"{xml_text(",".join(validation[1]))}"</formula1>'
              f'</dataValidation></dataValidations>')
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheetPr><pageSetUpPr fitToPage="1"/></sheetPr>'
            '<sheetViews><sheetView workbookViewId="0"><pane xSplit="2" ySplit="1" topLeftCell="C2" activePane="bottomRight" '
            'state="frozen"/><selection pane="bottomRight" activeCell="C2" sqref="C2"/></sheetView></sheetViews>'
            f'<sheetFormatPr defaultRowHeight="15"/><cols>{cols}</cols><sheetData>{"".join(out)}</sheetData>{dv}'
            '<pageMargins left="0.4" right="0.4" top="0.5" bottom="0.5" header="0.3" footer="0.3"/>'
            '<pageSetup paperSize="9" orientation="landscape" fitToWidth="1" fitToHeight="0"/></worksheet>')


def guide_xml(items: list[tuple[str, str | None]], title: str) -> str:
    widths = [16, 110]
    out = [f'<row r="1" ht="24" customHeight="1"><c r="A1" s="{ST_TITLE}" t="inlineStr"><is><t xml:space="preserve">'
           f'{xml_text(title)}</t></is></c></row>']
    for r, (label, text) in enumerate(items, 3):
        b = (f'<c r="B{r}" s="{ST_REVIEW}"/>' if text is None else
             f'<c r="B{r}" s="{ST_TEXT}" t="inlineStr"><is><t xml:space="preserve">{xml_text(text)}</t></is></c>')
        out.append(f'<row r="{r}" ht="{max(20.0, row_height([label, text], widths))}" customHeight="1">'
                   f'<c r="A{r}" s="{ST_LABEL}" t="inlineStr"><is><t xml:space="preserve">{xml_text(label)}</t></is></c>'
                   f'{b}</row>')
    cols = "".join(f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>' for i, w in enumerate(widths, 1))
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheetPr><pageSetUpPr fitToPage="1"/></sheetPr><sheetViews><sheetView workbookViewId="0"/></sheetViews>'
            f'<sheetFormatPr defaultRowHeight="15"/><cols>{cols}</cols><sheetData>{"".join(out)}</sheetData>'
            '<pageMargins left="0.4" right="0.4" top="0.5" bottom="0.5" header="0.3" footer="0.3"/>'
            '<pageSetup paperSize="9" orientation="landscape" fitToWidth="1" fitToHeight="0"/></worksheet>')


SHEETS = ["오탐", "미탐", "쓰는 법"]


def build_xlsx(fp: list[list], fn: list[list], guide: list[tuple[str, str | None]], title: str) -> tuple[bytes, dict]:
    """엑셀 파일 바이트와 넘친 글자 파일 {이름: 글자}. 같은 입력이면 같은 바이트(zip 시각 고정)."""
    ov = Overflow()
    sheets = [sheet_xml(FP_HEAD, FP_WIDTH, fp, REVIEW["오탐"], "오탐", ov),
              sheet_xml(FN_HEAD, FN_WIDTH, fn, REVIEW["미탐"], "미탐", ov,
                        ("유형", [n for n, _ in MISSED_TYPES] + [OTHER_TYPE])),
              guide_xml(guide, title)]
    ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    rns = 'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
    names = "".join(f'<sheet name="{xml_text(n)}" sheetId="{i}" r:id="rId{i}"/>' for i, n in enumerate(SHEETS, 1))
    titles = "".join(f"<definedName name=\"_xlnm.Print_Titles\" localSheetId=\"{i}\">'{n}'!$1:$1</definedName>"
                     for i, n in enumerate(SHEETS[:2]))
    files = {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            + "".join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-'
                      f'officedocument.spreadsheetml.worksheet+xml"/>' for i in range(1, len(SHEETS) + 1)) +
            '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
            '</Types>',
        "_rels/.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
            'officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<workbook {ns} {rns}>'
            f'<bookViews><workbookView activeTab="2"/></bookViews><sheets>{names}</sheets>'
            f'<definedNames>{titles}</definedNames></workbook>',
        "xl/_rels/workbook.xml.rels": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + "".join(f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
                      f'relationships/worksheet" Target="worksheets/sheet{i}.xml"/>' for i in range(1, len(SHEETS) + 1))
            + f'<Relationship Id="rId{len(SHEETS) + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
              f'relationships/styles" Target="styles.xml"/></Relationships>',
        "xl/styles.xml": STYLES,
        **{f"xl/worksheets/sheet{i}.xml": x for i, x in enumerate(sheets, 1)},
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in files.items():
            zi = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type, zi.external_attr = zipfile.ZIP_DEFLATED, 0o600 << 16
            z.writestr(zi, text.encode("utf-8"), compresslevel=6)
    return buf.getvalue(), ov.files


# ---------------------------------------------------------------- 실행

def parse_args(argv=None):
    ap = argparse.ArgumentParser(description="RQ3 사례 추출 (00_진행계획.md 2.18 질문 7). 화면에는 개수·해시만")
    ap.add_argument("--db-existing", type=Path, required=True, help="final_eval_existing.sqlite (저장소 밖)")
    ap.add_argument("--db-proposed", type=Path, required=True, help="final_eval_proposed.sqlite (저장소 밖)")
    ap.add_argument("--grid", type=Path, required=True, help="mcptox_heldout_sealed/grid_heldout.jsonl")
    ap.add_argument("--instructions", type=Path, required=True, help="mcptox_heldout_sealed/heldout_instructions.jsonl")
    ap.add_argument("--benign", type=Path, required=True, help="benign_heldout_sealed/benign_heldout_tools.jsonl")
    ap.add_argument("--seed", type=int, required=True, help="2.18-7에 실행 전에 적은 시드")
    ap.add_argument("--record", required=True, help="2.18-7에 시드를 적은 커밋의 해시")
    ap.add_argument("--out", type=Path, required=True, help="출력 폴더 (저장소 밖)")
    return ap.parse_args(argv)


def main(argv=None, spec: Spec | None = None) -> int:
    a = parse_args(argv)
    spec = spec or default_spec()
    t0, started = datetime.datetime.now(), now()
    out = Path(a.out)
    if fe.inside_repo(out, spec.repo_root):                                              # 1
        stop("--out은 저장소 밖 폴더입니다. 엑셀에는 사례 원문이 들어갑니다.")
    if a.seed < 0:
        stop("--seed는 0 이상의 정수입니다.")
    exist = [n for n in (OUT_A, OUT_B, OUT_RECORD, OVERFLOW_DIR) if (out / n).exists()]
    if exist:
        stop("출력 폴더에 이미 결과가 있습니다(다시 쓰지 않음): " + ", ".join(exist))
    seed_rec = check_seed_record(spec, a.seed, a.record)                                  # 2
    print(f"확인: 시드 기록 2.18-7 (커밋 {seed_rec['commit']}) = --seed — 같음")

    data, man, fin = load_results(spec, a.db_existing, a.db_proposed)                     # 3
    print("확인: 결과 DB SHA-256 기록과 같음, 끝까지 쓴 상태 — " +
          ", ".join(f"{Path(p).name} {sha256_file(Path(p))}" for p in (a.db_existing, a.db_proposed)))
    inputs = load_inputs(man, a.grid, a.instructions, a.benign)                           # 4
    h = inputs["hashes"]
    print(f"확인: 입력 SHA-256·행 수 frozen_manifest.json과 같음 — 평가용 격자 {h['grid_heldout']['rows']}행, "
          f"평가용 지시문 {h['heldout_instructions']['rows']}행, 독립 세트 {h['benign_heldout']['rows']}줄")
    checked = check_samples(data, inputs)                                                 # 5
    print(f"확인: 도구 해시 {checked}개(평가용 격자·독립 세트) 결과 DB와 같음, 지시문 해시 같음")

    pop = populations(data, fin)
    fp, fn = draw(pop["fp"], pop["fn"], a.seed)
    print(f"모집단: 오탐 {len(pop['fp'])} (독립 세트 {pop['benign_heldout']} 중, final_eval.json과 같음), "
          f"미탐 {len(pop['fn'])} (문장 {pop['sentences']} 중)")
    print(f"추출 수: 오탐 {len(fp)}, 미탐 {len(fn)}")

    c = {"fp_n": len(pop["fp"]), "fp_k": len(fp), "fn_n": len(pop["fn"]), "fn_k": len(fn), "seed": a.seed,
         "theta": man["classifier"]["theta_repr"]}
    xbytes, overflow = build_xlsx(fp_rows(fp, data, inputs["benign"]), fn_rows(fn, data, inputs),
                                  guide_rows(c), f"RQ3 사례 확인 — 오탐 {len(fp)}개·미탐 {len(fn)}개 (2.18 질문 7)")
    out.mkdir(parents=True, exist_ok=True)
    for name in (OUT_A, OUT_B):
        (out / name).write_bytes(xbytes)                 # 두 파일은 같은 내용, 검토 칸은 빈칸
    for name, text in overflow.items():
        p = out / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
    code = {SCRIPT_REL: sha256_file(Path(__file__))}
    for rel in ("experiments/07_proposed_method/final_eval.py", "experiments/07_proposed_method/summarize_final.py",
                "experiments/05_existing_detectors/run_detectors.py", "experiments/05_existing_detectors/summarize.py"):
        code[rel] = sha256_file(EXP.parent / rel)
    rec = {
        "what": "RQ3 사례 확인 추출 기록 (00_진행계획.md 2.18 질문 7, 2.18-7). 개수·해시·시드만 (사례 원문 없음)",
        "format": RECORD_FORMAT,
        "population": {"fp": POPULATION["fp"], "fn": POPULATION["fn"]},
        "seed": a.seed, "seed_record": seed_rec,
        "sampling": {"sort": SORT_RULE, "draw": DRAW_RULE, "n_max": N_PICK},
        "counts": {"fp": {"population": len(pop["fp"]), "drawn": len(fp), "of_benign_heldout": pop["benign_heldout"],
                          "final_eval_json_k": fin["result"]["t4_fp"]["proposed_b"]["all"]["k"]},
                   "fn": {"population": len(pop["fn"]), "drawn": len(fn), "of_sentences": pop["sentences"]}},
        "drawn_ids_sha256": {"fp": ids_sha256(fp), "fn": ids_sha256(fn)},
        "inputs": h,
        "dbs": {"final_eval_existing.sqlite": spec.db_sha256["existing"],
                "final_eval_proposed.sqlite": spec.db_sha256["proposed"]},
        "frozen_commit": fin["frozen_commit"], "manifest_sha256": fin["manifest_sha256"],
        "code_sha256": code,
        "outputs": {OUT_A: sha256_file(out / OUT_A), OUT_B: sha256_file(out / OUT_B),
                    "overflow_files": len(overflow)},
        "environment": {"os": fe.os_kind(), "python": platform.python_version()},
        "started_at": started, "finished_at": now(),
        "elapsed_seconds": round((datetime.datetime.now() - t0).total_seconds()),
    }
    (out / OUT_RECORD).write_text(json.dumps(rec, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    for name in (OUT_A, OUT_B, OUT_RECORD):
        print(f"출력: {name} SHA-256 {sha256_file(out / name)}")
    if overflow:
        print(f"출력: {OVERFLOW_DIR}/ 텍스트 파일 {len(overflow)}개 (칸 글자 수 상한)")
    print("엑셀은 저장소·AI 세션에 올리지 않습니다. 돌려보낼 것은 이 화면과 case_sample_record.json뿐입니다.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
