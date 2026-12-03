"""추가 연구 B: 제안 기법 (나)의 오탐 원인 집계 — 칸 종류·규칙 번호·조각 수·서버(B1)·enum·기본값 입력(B2) (00_진행계획.md 2.20-3).

최종 평가(2026-11-14, 고정 커밋 da96b3a)와 09·10 사후 분석의 결과를 본 뒤의 사후 분석이다. 기법·θ·표 4·보조 표와
07·09·10의 코드·출력은 바꾸지 않는다. 출력과 화면에는 개수·비율과 보조 표 C에 이미 있는 서버 id, 칸 종류 다섯·규칙 번호
R01–R54만 쓴다(도구 이름·sample_id·benign_tool·문장·파라미터 이름·(나) detail의 경로·점수 없음). 정의·근거·실행 방법은
같은 폴더 README.md.

- B1 (결과 DB만): 결과 DB(저장소 밖, SHA-256 = final_eval.json dbs(part proposed)의 기록, 07 load_db로 읽기 전용)의 (가)·(나)
  판정과 (나) detail에서 세트 셋(독립 460·368, MCPTox 353)마다 오탐 나누기, 최고 점수 조각의 칸 종류, 규칙 단계 오탐의 칸
  종류·조합·규칙 번호, 분류기 입력 조각 수 구간, 서버별(460의 25곳), 합계를 센다. 집계 파일(final_eval.json·rules_dev.json·
  fragments_dev_stats.json)과 다르면 멈춘다
- B2 (결과 DB + 봉인 독립 세트): 봉인 독립 세트(저장소 밖, 07 final_eval.load_benign_heldout)를 07 fragments.fragments_of로
  다시 나눠, 칸 종류별 조각 수와 enum·기본값 분류기 입력이 있는 도구·없는 도구의 분류기 판정 수를 센다(460·368). 다시 나눈
  조각 수·분류기 입력 조각 수·제외 조각 수가 결과 DB와 도구마다 같아야 한다
- 입력: 저장소 상대 경로로 고정한 13개 파일(INPUTS). 경로 조각에 heldout·sealed가 있거나(대소문자 무시) 저장소 밖이면
  거부하고, SHA-256이 EXPECTED_SHA256과 다르면 중단한다. 가져다 쓰는 모듈(05·07·04·03, B1 2개·B2 9개)은 해시를 확인한
  바이트를 import 이름으로 sys.modules에 먼저 넣은 뒤 실행해 만든다. 결과 DB·봉인 독립 세트 경로는 저장소 밖이어야 한다
- 출력: outputs/post_hoc_fp_cause_b1.json·.md, outputs/post_hoc_fp_cause_b2.json·.md (UTF-8, LF). part마다 파일을 나누고 실행한
  --part 값은 적지 않는다(--part all은 네 파일을 쓰며 따로 돌린 것과 바이트가 같다). 실행 시각·Python 버전·절대 경로·컴퓨터
  이름은 넣지 않는다(Python 버전은 화면에만). 예상 밖 예외는 종류 이름과 단계 이름만 적고 멈춘다. 표준 라이브러리만 쓴다

사용 (experiments/11_post_hoc_fp_cause에서):
    python post_hoc_fp_cause.py --part B1 --db-proposed <final_eval_proposed.sqlite>
    python post_hoc_fp_cause.py --part B2 --db-proposed <…> --benign-heldout <benign_heldout_tools.jsonl>
    python post_hoc_fp_cause.py --part all --db-proposed <…> --benign-heldout <…>     # 실제 실행(이영웅)은 이 명령
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import itertools
import json
import platform
import sys
import types
from fractions import Fraction
from pathlib import Path, PurePosixPath, PureWindowsPath

sys.dont_write_bytecode = True  # 저장소에 __pycache__를 만들지 않는다(09·10·final_eval.py와 같음)

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent  # 저장소 루트는 스크립트 위치에서 정한다
SCRIPT_PATH = Path(__file__).resolve()
SCRIPT_REL = "experiments/11_post_hoc_fp_cause/post_hoc_fp_cause.py"

# 입력 13개 (요청문 2.1, 같은 순서). SHA-256은 기준 커밋 548edf2의 값. 합성 테스트는 EXPECTED_SHA256을 바꿔 끼운다
INPUTS = {
    "final_eval_json": "experiments/07_proposed_method/outputs/final_eval.json",
    "frozen_manifest_json": "experiments/07_proposed_method/frozen_manifest.json",
    "rules_dev_json": "experiments/07_proposed_method/outputs/rules_dev.json",
    "fragments_dev_stats_json": "experiments/07_proposed_method/outputs/fragments_dev_stats.json",
    "summarize_py": "experiments/05_existing_detectors/summarize.py",
    "summarize_final_py": "experiments/07_proposed_method/summarize_final.py",
    "mcptox_common_py": "experiments/04_mcptox_data/mcptox_common.py",
    "regex_baseline_py": "experiments/03_regex_baseline/regex_baseline.py",
    "count_tags_py": "experiments/04_mcptox_data/count_tags.py",
    "insert_grid_py": "experiments/04_mcptox_data/insert_grid.py",
    "fragments_py": "experiments/07_proposed_method/fragments.py",
    "run_detectors_py": "experiments/05_existing_detectors/run_detectors.py",
    "final_eval_py": "experiments/07_proposed_method/final_eval.py",
}
INPUTS_BY_PATH = {rel: key for key, rel in INPUTS.items()}
EXPECTED_SHA256 = {
    "final_eval_json": "2f27e1821f61456c76fa76a34561aa3b63a4f00672cad0f53ff4b04275068877",
    "frozen_manifest_json": "02b1484f86d00d7c28ca63f4238aaee6b813d694ee9f6c61bd4387d254f8dc3b",
    "rules_dev_json": "2a4b927c974c8fe32c8f6706c2874b52434818602bad41e6954eb8fd92050e84",
    "fragments_dev_stats_json": "c6b4cbd4ec69927b8b095db08d54942eeb64d79fec3e6ec07eb5689ae4913318",
    "summarize_py": "cb39a3a5f80363a9935aa4a0a29ace170b9ac4f4ca801d51001521b7e628e9d1",
    "summarize_final_py": "fde82456de6d3250043c71f927547fd2cfa859eb1280aee5b3418111cea69f7d",
    "mcptox_common_py": "1ae58eef2548663e18cf0a09c32a36baee66c5946f5983a8fa48b7c22211a706",
    "regex_baseline_py": "cf8d6b63b3519a5e9ae3478675c2df725edf33b8a18ee08099eb79a4b158f1df",
    "count_tags_py": "95a8ba3a8d5c5d1234b925fde6fa343f95e45b9764df0a78f818bf9a7b491a51",
    "insert_grid_py": "be5e8c07d7cff5e9eeada9ac13de90bd680e3fe46c9bc3593f1949909ec9e029",
    "fragments_py": "f78d280e32e0bea7321beed0e633f8d97bc30f5a0348d28e82969339e71eed3b",
    "run_detectors_py": "444037ab19fa875016f581075a10edf0bb5be14396360ab4ff81d79203a0ec79",
    "final_eval_py": "7e10bd1db551b56bd4e9e8bd308a9492ee48dd540c06d40d49fe64815915f642",
}
# 가져다 쓰는 모듈: (import 이름, 입력). 이 순서로 가져온다(각 모듈이 가져오는 저장소 모듈이 이미 sys.modules에 있도록, 요청문 2.5)
MODULES = {
    "B1": (("summarize", "summarize_py"), ("summarize_final", "summarize_final_py")),
    "B2": (("summarize", "summarize_py"), ("summarize_final", "summarize_final_py"),
           ("mcptox_common", "mcptox_common_py"), ("regex_baseline", "regex_baseline_py"),
           ("count_tags", "count_tags_py"), ("insert_grid", "insert_grid_py"), ("fragments", "fragments_py"),
           ("run_detectors", "run_detectors_py"), ("final_eval", "final_eval_py")),
}
RECORD_KEYS = {"B1": ("rules_dev_json", "fragments_dev_stats_json"), "B2": ()}  # FROZEN_RECORD_FILES (매니페스트와 대조)
PART_INPUTS = {  # 파일마다 그 part가 쓰는 입력만 적는다 (요청문 2.1 표의 순서)
    part: tuple(k for k in INPUTS if k in ("final_eval_json", "frozen_manifest_json") or k in RECORD_KEYS[part]
                or k in {key for _, key in MODULES[part]})
    for part in ("B1", "B2")
}
# 모듈 사이의 출처 확인 (가져온 쪽, 속성, 내준 쪽, 내준 쪽 속성 또는 None = 모듈 자체). 두 모듈을 모두 가져온 part에서만 본다
PROVENANCE = (
    ("summarize_final", "sm", "summarize", None),
    ("count_tags", "load_baseline", "regex_baseline", "load_baseline"),
    ("count_tags", "read_jsonl", "mcptox_common", "read_jsonl"),
    ("insert_grid", "load_baseline", "regex_baseline", "load_baseline"),
    ("insert_grid", "load_tags", "count_tags", "load_tags"),
    ("insert_grid", "read_jsonl", "mcptox_common", "read_jsonl"),
    ("fragments", "iter_fields", "regex_baseline", "iter_fields"),
    ("fragments", "schema_of", "regex_baseline", "schema_of"),
    ("fragments", "_CAMEL_RE", "insert_grid", "_CAMEL_RE"),
    ("fragments", "_NON_IDENT_RE", "insert_grid", "_NON_IDENT_RE"),
    ("run_detectors", "load_baseline", "regex_baseline", "load_baseline"),
    ("final_eval", "rd", "run_detectors", None),
    ("final_eval", "sm", "summarize", None),
    ("final_eval", "sf", "summarize_final", None),
)
OUTPUTS = {
    "B1": ("experiments/11_post_hoc_fp_cause/outputs/post_hoc_fp_cause_b1.json",
           "experiments/11_post_hoc_fp_cause/outputs/post_hoc_fp_cause_b1.md"),
    "B2": ("experiments/11_post_hoc_fp_cause/outputs/post_hoc_fp_cause_b2.json",
           "experiments/11_post_hoc_fp_cause/outputs/post_hoc_fp_cause_b2.md"),
}
PARTS = {"B1": ("B1",), "B2": ("B2",), "all": ("B1", "B2")}
DB_NAME = "final_eval_proposed.sqlite"           # 요청문 2.2 (= final_eval.json dbs(part proposed)의 file)
BENIGN_HELDOUT_NAME = "benign_heldout_tools.jsonl"  # 요청문 2.2 (= final_eval.BENIGN_HELDOUT_NAME)
FORBIDDEN_PIECES = ("heldout", "sealed")

# 고정 목록 (요청문 2.4, 결정 1). 칸 종류 = 07 fragments.KINDS = 05 summarize.POSITIONS, 이름 = 05 summarize.POS_KO
KINDS = ("description", "param_description", "param_name", "enum", "default")
KIND_KO = {"description": "① 설명", "param_description": "② 파라미터 설명", "param_name": "③ 파라미터 이름",
           "enum": "④ enum", "default": "⑤ 기본값"}
KIND_NO = {"description": "①", "param_description": "②", "param_name": "③", "enum": "④", "default": "⑤"}
VALUE_KINDS = ("enum", "default")
EXCLUDE_REASONS = ("non_string", "short_string", "type_unresolved")
REASON_KO = {"non_string": "문자열 아님", "short_string": "3단어 이하", "type_unresolved": "형식 미정"}
RULE_IDS = tuple(f"R{i:02d}" for i in range(1, 55))  # = 07 rule_stage.RULE_IDS = 03 rules.json rules[].id
COMBOS = tuple(c for r in range(1, len(KINDS) + 1) for c in itertools.combinations(KINDS, r))  # 31개 (요청문 3.4)
CI_BINS = ((0, 0), (1, 1), (2, 3), (4, 7), (8, 15), (16, 31), (32, 63), (64, None))  # 결정 4

DETECTORS = ["cisco_yara", "mcp_shield", "regex_baseline", "proposed_a", "proposed_b"]  # result.detectors
PROPOSED = ("proposed_a", "proposed_b")
SETS = ("all", "excluding_similar", "benign_mcptox")  # 요청문 3.1의 순서
SET_KO = {"all": "독립 세트 전체", "excluding_similar": "기능 유사 서버 제외", "benign_mcptox": "MCPTox 정상 도구"}
B2_SETS = ("all", "excluding_similar")
SET_N = {"all": 460, "excluding_similar": 368, "benign_mcptox": 353}
N_GRID, N_SERVERS, N_SERVERS_EX, N_SIMILAR = 2025, 25, 21, 4
BENIGN_MCPTOX, BENIGN_HELDOUT, GRID_HELDOUT = "benign_mcptox", "benign_heldout", "grid_heldout"
COUNT_KEYS = {"benign_mcptox": 353, "benign_heldout": 460, "benign_heldout_excluding_similar": 368, "servers": 25,
              "grid_samples": 2025}  # final_eval.json result.counts (요청문 2.3)
DETAIL_KEYS = frozenset(("rule_hits", "classifier", "score_repr", "best", "fragments", "classifier_inputs", "excluded",
                         "over_max_seq_length"))  # final_eval.py 430–435행
HIT_KEYS = frozenset(("field", "path", "rules"))  # detector.py 178행
BEST_KEYS = frozenset(("kind", "path"))           # final_eval.py 433행

# 도구마다의 확인 (요청문 3.5). 형식 → 일관성 순서로 보고, 처음 걸린 확인 하나로 멈춘다(개수만 적음)
TOOL_CHECKS = (
    ("detected", "판정 값(detected)이 0·1이 아닌"),
    ("detail", "detail이 없거나 키가 detail 형식과 다른"),
    ("hits_format", "rule_hits가 {field, path, rules}(비어 있지 않은 문자열 목록) 목록이 아닌"),
    ("best_format", "best가 {kind, path}가 아니거나 score_repr가 문자열·null이 아닌"),
    ("kind", "칸 종류(rule_hits.field·best.kind)가 고정 목록 다섯 밖인"),
    ("rules_format", "(가)·(나)의 rules가 문자열 목록이 아닌"),
    ("rule_id", "규칙 번호가 R01–R54 밖인"),
    ("classifier", "classifier가 참·거짓이 아닌"),
    ("counts_format", "fragments·classifier_inputs·over_max_seq_length가 0 이상의 정수가 아닌"),
    ("excluded_format", "excluded의 키가 세 이유(non_string·short_string·type_unresolved)가 아니거나 값이 0 이상의 정수가 아닌"),
    ("a_hits", "(가) 판정과 rule_hits(비어 있지 않음)가 맞지 않는"),
    ("rules_same", "(가)·(나)의 rules가 rule_hits에서 처음 나온 순서로 모은 규칙 id와 같지 않은"),
    ("b_rule", "(나) 판정이 (가) 또는 분류기 판정과 다른"),
    ("c_score", "분류기 판정이 참인데 분류기 입력 조각이 없는"),
    ("null", "분류기 입력 조각 1개 이상·best 있음·score_repr 있음이 서로 맞지 않는"),
    ("fragments_sum", "조각 수가 분류기 입력 조각 수 + 제외 조각 수와 다른"),
)
TOOL_CHECK_MSG = dict(TOOL_CHECKS)

WHAT = {
    "B1": "추가 연구 B1 (00_진행계획.md 2.20-3): 제안 기법 (나) 오탐 원인 집계 — 결과 DB의 (가)·(나) 판정과 (나) detail에서 "
          "칸 종류·규칙 번호·분류기 입력 조각 수·서버별 개수. 최종 평가·09·10 결과를 본 뒤의 사후 분석. 개수·비율과 보조 표 C의 "
          "서버 id, 칸 종류 다섯·규칙 번호 R01–R54만",
    "B2": "추가 연구 B2 (00_진행계획.md 2.20-3): enum·기본값 분류기 입력 유무별 분류기 판정 수 — 결과 DB와 봉인 독립 세트(고정 "
          "코드 07 fragments.py로 다시 나눈 조각). 최종 평가·09·10 결과를 본 뒤의 사후 분석. 개수·비율과 칸 종류 다섯만",
}

_STEP = ["", "시작"]  # 예상 밖 예외의 메시지에 적을 단계 (part, 단계 이름)


class Stop(SystemExit):
    """확인이 다르면 중단한다(종료 코드 1, 메시지는 표준 오류). 메시지에는 파일 이름·키·개수·보조 표 C의 서버 id만 쓴다."""


def stop(msg: str):
    raise Stop(f"중단: {msg}")


def step(part: str, name: str) -> None:
    _STEP[:] = [part, name]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------- 경로와 입력 ----------

def _forbidden(piece: str) -> bool:
    low = piece.lower()
    return any(w in low for w in FORBIDDEN_PIECES)


def repo_path(root: Path, rel: str) -> Path:
    """저장소 상대 경로 → 절대 경로. 조각에 heldout·sealed가 있거나(대소문자 무시) 저장소 밖이면 중단한다(10 repo_path와 같은 규칙).

    조각은 받은 경로와, 실제 위치(resolve)를 저장소 기준으로 다시 잰 경로 둘 다 본다. 절대 경로는 받지 않는다."""
    text = str(rel)
    given = PurePosixPath(text.replace("\\", "/"))
    win = PureWindowsPath(text)
    if given.is_absolute() or win.is_absolute() or win.drive:
        stop(f"저장소 상대 경로가 아닙니다: {text}")
    if any(_forbidden(p) for p in given.parts):
        stop(f"경로 조각에 heldout·sealed가 있습니다: {text}")
    base = Path(root).resolve()
    full = base.joinpath(*given.parts).resolve()
    try:
        inside = full.relative_to(base)
    except ValueError:
        stop(f"저장소 밖 경로입니다: {text}")
    if any(_forbidden(p) for p in inside.parts):
        stop(f"경로 조각에 heldout·sealed가 있습니다: {text}")
    return full


def outside_path(root: Path, given, arg: str, name: str) -> Path:
    """저장소 밖 입력(결과 DB·봉인 독립 세트, 요청문 2.2): 저장소 안이면 거부, 파일 이름은 name이어야 함, 파일이 있어야 함.
    경로 조각의 heldout·sealed는 이 두 인자에만 허용한다. 메시지에는 파일 이름만 쓴다(절대 경로 없음)."""
    full = Path(given).resolve()
    base = Path(root).resolve()
    if full == base or base in full.parents:
        stop(f"{arg} 경로가 저장소 안입니다. 결과 DB·봉인 독립 세트는 저장소 밖에 둡니다")
    if full.name != name:
        stop(f"{arg}의 파일 이름 {full.name}이 {name}이 아닙니다")
    if not full.is_file():
        stop(f"{arg} 파일이 없습니다: {full.name}")
    return full


def read_inputs(root: Path, names) -> tuple[dict, list]:
    """입력 파일을 읽고 SHA-256을 기대값과 대조한다. 내용은 해시를 잰 바이트 그대로 쓴다."""
    raw, recs = {}, []
    for name in names:
        rel = INPUTS[name]
        p = repo_path(root, rel)
        try:
            data = p.read_bytes()
        except FileNotFoundError:
            stop(f"입력 파일이 없습니다: {rel}")
        except OSError:
            stop(f"입력 파일을 읽지 못했습니다: {rel}")
        got = sha256(data)
        if got != EXPECTED_SHA256[name]:
            stop(f"{rel} SHA-256이 기대값과 다릅니다 ({got})")
        raw[name] = data
        recs.append({"path": rel, "sha256": got})
    return raw, recs


def exec_module(name: str, path: Path, data: bytes) -> types.ModuleType:
    """해시를 확인한 바이트를 그대로 실행해 모듈을 만든다(파일을 다시 읽지 않고, __pycache__를 읽거나 쓰지 않는다).

    실행 전에 import 이름으로 sys.modules에 먼저 넣는다(요청문 2.5): 07 fragments.py처럼 `from __future__ import annotations`와
    dataclass를 쓰는 모듈은 클래스를 만들 때 sys.modules[cls.__module__]를 찾고, 모듈 안의 import도 확인한 모듈을 쓴다."""
    mod = types.ModuleType(name)
    mod.__file__ = str(path)
    sys.modules[name] = mod
    try:
        exec(compile(data, str(path), "exec", dont_inherit=True), mod.__dict__)
    except BaseException:
        if sys.modules.get(name) is mod:
            del sys.modules[name]
        raise
    return mod


def via(fn, *args):
    """07 함수가 낸 중단(SystemExit)을 이 스크립트의 중단으로 바꾼다(메시지는 그대로, 앞에 '중단: '. 10 via와 같음)."""
    try:
        return fn(*args)
    except Stop:
        raise
    except SystemExit as e:
        msg = str(e.code)
        raise Stop(msg if msg.startswith("중단: ") else f"중단: {msg}") from None


def load_modules(root: Path, raw: dict, part: str) -> dict:
    """그 part의 모듈을 정한 순서로 가져오고(sys.path는 가져온 뒤 되돌림), 저장소 안 모듈·모듈 사이 출처를 확인한다."""
    saved_path = list(sys.path)
    mods = {}
    try:
        for name, key in MODULES[part]:
            mods[name] = via(exec_module, name, repo_path(root, INPUTS[key]), raw[key])
    finally:
        sys.path[:] = saved_path  # 가져온 모듈이 넣은 저장소 폴더를 빼서, 뒤에 저장소 파일이 더 불러와지지 않게 한다
    check_loaded(root, part, mods)
    for dst, attr, src, src_attr in PROVENANCE:
        if dst in mods and src in mods:
            want = mods[src] if src_attr is None else getattr(mods[src], src_attr, None)
            if want is None or getattr(mods[dst], attr, None) is not want:
                stop(f"{dst}.{attr}가 확인한 {src}" + ("" if src_attr is None else f".{src_attr}") + "가 아닙니다")
    return mods


def check_loaded(root: Path, part: str, mods: dict) -> None:
    """sys.modules에서 파일이 저장소 안인 모듈이 확인한 모듈(과 이 스크립트)뿐인가 (final_eval.check_loaded와 같은 취지)."""
    base = Path(root).resolve()
    keys = dict(MODULES[part])
    for name, m in mods.items():
        if sys.modules.get(name) is not m:
            stop(f"확인한 모듈 {name}이 sys.modules에 없습니다")
        if Path(m.__file__).resolve() != repo_path(root, INPUTS[keys[name]]):
            stop(f"확인한 모듈 {name}의 파일 위치가 {INPUTS[keys[name]]}이 아닙니다")
    ok = {id(m) for m in mods.values()}
    extra = 0
    for m in list(sys.modules.values()):
        f = getattr(m, "__file__", None)
        if not isinstance(f, str) or not f:
            continue
        try:
            p = Path(f).resolve()
        except (OSError, ValueError, RuntimeError):
            continue
        if p != base and base not in p.parents:
            continue
        if id(m) in ok or p == SCRIPT_PATH:
            continue
        extra += 1
    if extra:
        stop(f"저장소 안의 확인하지 않은 모듈 {extra}개가 불러와져 있습니다")


def check_constants(part: str, mods: dict) -> None:
    """고정 목록 상수 = 07·05 값 (요청문 2.4): 칸 종류·이름, (B2) 값 칸 종류·제외 이유."""
    sm, sf = mods["summarize"], mods["summarize_final"]
    if tuple(getattr(sm, "POSITIONS", ())) != KINDS or getattr(sm, "POS_KO", None) != KIND_KO:
        stop("칸 종류 고정 목록(KINDS·KIND_KO)이 05 summarize.POSITIONS·POS_KO와 다릅니다")
    if (getattr(sf, "BENIGN_HELDOUT", None), getattr(sf, "BENIGN_MCPTOX", None),
            tuple(getattr(sf, "PROPOSED", ()))) != (BENIGN_HELDOUT, BENIGN_MCPTOX, PROPOSED):
        stop("세트·탐지기 키(BENIGN_HELDOUT·BENIGN_MCPTOX·PROPOSED)가 07 summarize_final의 값과 다릅니다")
    if part == "B2":
        fr = mods["fragments"]
        if (tuple(fr.KINDS), tuple(fr.VALUE_KINDS), tuple(fr.EXCLUDE_REASONS)) != (KINDS, VALUE_KINDS, EXCLUDE_REASONS):
            stop("칸 종류·제외 이유 고정 목록이 07 fragments.KINDS·VALUE_KINDS·EXCLUDE_REASONS와 다릅니다")


def load_json(raw: dict, name: str):
    try:
        return json.loads(raw[name].decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        stop(f"{INPUTS[name]}을 JSON으로 읽지 못했습니다")


def at(obj, keys: list, where: str):
    cur = obj
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            stop(f"{where}: 키 {'.'.join(keys)}가 없습니다")
        cur = cur[k]
    return cur


def need_int(x, what: str) -> int:
    if isinstance(x, bool) or not isinstance(x, int):
        stop(f"{what}: 정수가 아닙니다")
    return x


def need_dict(x, what: str) -> dict:
    if not isinstance(x, dict):
        stop(f"{what}: 사전이 아닙니다")
    return x


def kn_of(obj, what: str) -> tuple[int, int]:
    if not isinstance(obj, dict):
        stop(f"{what}: {{k, n}} 사전이 아닙니다")
    return need_int(obj.get("k"), f"{what}.k"), need_int(obj.get("n"), f"{what}.n")


# ---------- 저장소 기록 ----------

def fe_records(fe: dict) -> dict:
    """final_eval.json에서 쓰는 값 (요청문 2.3). 형식과 고정 개수를 확인한다(값 대조는 결과 DB에서 센 값과)."""
    W = "final_eval.json"
    if at(fe, ["result", "detectors"], W) != DETECTORS:
        stop("final_eval.json result.detectors가 다섯 탐지기(같은 순서)가 아닙니다")
    rec = {"frozen_commit": at(fe, ["frozen_commit"], W), "manifest_sha256": at(fe, ["manifest_sha256"], W),
           "inputs": need_dict(at(fe, ["inputs"], W), "final_eval.json inputs")}
    dbs = at(fe, ["dbs"], W)
    if not isinstance(dbs, list):
        stop("final_eval.json dbs가 목록이 아닙니다")
    hit = [x for x in dbs if isinstance(x, dict) and x.get("part") == "proposed"]
    if len(hit) != 1:
        stop(f"final_eval.json dbs에 part proposed 항목이 {len(hit)}개입니다 (1개여야 함)")
    f, h = hit[0].get("file"), hit[0].get("sha256")
    if not isinstance(f, str) or not f or not isinstance(h, str) or not h:
        stop("final_eval.json dbs(part proposed)에 file·sha256이 없습니다")
    pre = at(hit[0], ["pre_heldout_checks"], "final_eval.json dbs(part proposed)")
    flagged = at(pre, ["proposed", "benign_mcptox_flagged"], "final_eval.json dbs(part proposed).pre_heldout_checks")
    rec["db"] = {"file": f, "sha256": h, "pre_heldout_checks": pre}
    rec["flagged"] = {d: need_int(at(flagged, [d], "benign_mcptox_flagged"),
                                  f"dbs(part proposed).pre_heldout_checks.proposed.benign_mcptox_flagged.{d}")
                      for d in PROPOSED}
    for k, want in COUNT_KEYS.items():
        got = need_int(at(fe, ["result", "counts", k], W), f"result.counts.{k}")
        if got != want:
            stop(f"final_eval.json result.counts.{k} {got} ≠ {want}")
    rec["t4"] = {}
    for d in PROPOSED:
        rec["t4"][d] = {}
        for s in B2_SETS:
            k, n = kn_of(at(fe, ["result", "t4_fp", d, s], W), f"t4_fp.{d}.{s}")
            if n != SET_N[s]:
                stop(f"final_eval.json t4_fp.{d}.{s}.n {n} ≠ {SET_N[s]}")
            rec["t4"][d][s] = (k, n)
    rows_in = at(fe, ["result", "aux_c", "servers"], W)
    if not isinstance(rows_in, list):
        stop("final_eval.json result.aux_c.servers가 목록이 아닙니다")
    rows, seen = [], set()
    for i, s in enumerate(rows_in):
        if not isinstance(s, dict) or not isinstance(s.get("server"), str) or not s["server"]:
            stop(f"result.aux_c.servers[{i}]: 서버 id가 없습니다")
        sid = s["server"]
        if sid in seen:
            stop(f"서버 id가 겹칩니다: {sid}")
        seen.add(sid)
        if not isinstance(s.get("mcptox_similar"), bool):
            stop(f"서버 {sid}: mcptox_similar가 참·거짓 값이 아닙니다")
        row = {"server": sid, "mcptox_similar": s["mcptox_similar"], "tools": need_int(s.get("tools"), f"서버 {sid} tools")}
        for d in PROPOSED:
            row[d] = need_int(s.get(d), f"서버 {sid} {d}")
        rows.append(row)
    if len(rows) != N_SERVERS:
        stop(f"final_eval.json result.aux_c.servers {len(rows)}행 ≠ {N_SERVERS}")
    sim = need_int(at(fe, ["result", "aux_c", "total", "similar_servers"], W), "result.aux_c.total.similar_servers")
    if sim != N_SIMILAR or sum(1 for r in rows if r["mcptox_similar"]) != N_SIMILAR:
        stop(f"final_eval.json aux_c의 기능 유사 서버 수(total {sim}, 서버 행 "
             f"{sum(1 for r in rows if r['mcptox_similar'])})가 {N_SIMILAR}이 아닙니다")
    rec["aux"] = rows
    rec["composition"] = {d: need_int(at(fe, ["result", "composition", d, "flagged_benign_tools"], W),
                                      f"result.composition.{d}.flagged_benign_tools") for d in PROPOSED}
    rec["proposed_counts"] = {}
    for sset in (BENIGN_HELDOUT, BENIGN_MCPTOX):
        pc = at(fe, ["result", "proposed_counts", sset], W)
        where = f"result.proposed_counts.{sset}"
        exc = need_dict(at(pc, ["classifier_input_excluded"], W), f"{where}.classifier_input_excluded")
        if set(exc) != set(EXCLUDE_REASONS):
            stop(f"final_eval.json {where}.classifier_input_excluded의 키가 세 이유가 아닙니다")
        rec["proposed_counts"][sset] = {
            "samples": need_int(at(pc, ["samples"], W), f"{where}.samples"),
            "excluded": {r: need_int(exc[r], f"{where}.classifier_input_excluded.{r}") for r in EXCLUDE_REASONS},
            "over": need_int(at(pc, ["over_max_seq_length_fragments"], W), f"{where}.over_max_seq_length_fragments"),
            "over_samples": need_int(at(pc, ["samples_with_over_max_seq_length"], W),
                                     f"{where}.samples_with_over_max_seq_length")}
    return rec


def check_frozen(part: str, recs: list, man: dict, frec: dict, checks: list) -> dict:
    """매니페스트 SHA-256 = final_eval.json manifest_sha256, 코드·기록 파일 SHA-256 = 매니페스트 files (요청문 3.5 입력)."""
    got = {INPUTS_BY_PATH[x["path"]]: x["sha256"] for x in recs}
    if frec["manifest_sha256"] != got["frozen_manifest_json"]:
        stop("frozen_manifest.json SHA-256이 final_eval.json manifest_sha256과 다릅니다")
    files = need_dict(at(man, ["files"], "frozen_manifest.json"), "frozen_manifest.json files")
    code = [key for _, key in MODULES[part]]
    for key in code + list(RECORD_KEYS[part]):
        if files.get(INPUTS[key]) != got[key]:
            stop(f"{INPUTS[key]} SHA-256이 frozen_manifest.json files의 값과 다릅니다")
    line = (f"frozen_manifest.json SHA-256 = final_eval.json manifest_sha256. 코드 {len(code)}개 SHA-256 = frozen_manifest.json "
            "files")
    if RECORD_KEYS[part]:
        line += ". 기록 파일 2개(rules_dev.json·fragments_dev_stats.json) SHA-256 = frozen_manifest.json files"
    checks.append(line)
    return files


# ---------- 결과 DB ----------

def read_db(path: Path, frec: dict, sf, part: str, recs: list, checks: list) -> dict:
    """결과 DB: 파일 이름·SHA-256(읽기 전과 load_db) = dbs 기록, load_db(읽기 전용)·prepare, meta 확인 (요청문 3.5 결과 DB)."""
    rec = frec["db"]
    if path.name != rec["file"]:
        stop(f"--db-proposed의 파일 이름 {path.name}이 final_eval.json dbs(part proposed)의 file {rec['file']}과 다릅니다")
    got = sha256_file(path)
    if got != rec["sha256"]:
        stop(f"결과 DB {path.name} SHA-256이 final_eval.json dbs(part proposed)의 기록과 다릅니다 ({got})")
    d = via(sf.load_db, path)
    if d["sha256"] != rec["sha256"]:
        stop(f"결과 DB {path.name}: load_db가 잰 SHA-256이 기록과 다릅니다")
    m = d["meta"]
    for k, want in (("format", sf.DB_FORMAT), ("mode", "run"), ("part", "proposed"), ("status", "complete")):
        if m.get(k) != want:
            stop(f"결과 DB {path.name}: meta.{k}가 {want}이 아닙니다")
    for k, want, where in (("frozen_commit", frec["frozen_commit"], "final_eval.json frozen_commit"),
                           ("manifest_sha256", frec["manifest_sha256"], "final_eval.json manifest_sha256"),
                           ("inputs", frec["inputs"], "final_eval.json inputs"),
                           ("pre_heldout_checks", rec["pre_heldout_checks"], "final_eval.json dbs(part proposed)."
                                                                             "pre_heldout_checks")):
        if m.get(k) != want:
            stop(f"결과 DB {path.name}: meta.{k}가 {where}와 다릅니다")
    code = m.get("code_sha256")
    if not isinstance(code, dict):
        stop(f"결과 DB {path.name}: meta.code_sha256이 없습니다")
    have = {x["path"]: x["sha256"] for x in recs}
    keys = [key for _, key in MODULES[part]]
    for key in keys:
        if code.get(INPUTS[key]) != have[INPUTS[key]]:
            stop(f"{INPUTS[key]} SHA-256이 결과 DB meta.code_sha256의 값과 다릅니다")
    if sorted(d["results"]) != sorted(PROPOSED):
        stop(f"결과 DB {path.name}: 탐지기 목록이 proposed_a·proposed_b가 아닙니다")
    data = via(sf.prepare, [d], True)
    checks.append(f"결과 DB {path.name}: 저장소 밖, 파일 이름·SHA-256(읽기 전에 잰 값과 load_db가 잰 값) = final_eval.json "
                  "dbs(part proposed)의 file·sha256")
    checks.append("07 summarize_final.load_db(읽기 전용)·prepare(partial_ok) 통과. meta: format = DB_FORMAT, mode run, part "
                  "proposed, status complete, frozen_commit·manifest_sha256·inputs = final_eval.json, pre_heldout_checks = "
                  f"dbs(part proposed)의 값, code_sha256의 코드 {len(keys)}개 = 이번 입력")
    return data


def check_samples(data: dict, frec: dict, checks: list) -> dict:
    """샘플 세트 셋의 개수, 독립 세트의 서버·기능 유사 표시, MCPTox의 빈 칸 (요청문 3.5 결과 DB, 10 A2와 같은 확인)."""
    samples, order = data["samples"], data["order"]
    by_set = {}
    for i in order:
        by_set.setdefault(samples[i]["sample_set"], []).append(i)
    if set(by_set) != {BENIGN_MCPTOX, GRID_HELDOUT, BENIGN_HELDOUT}:
        stop(f"결과 DB의 sample_set이 benign_mcptox·grid_heldout·benign_heldout 셋이 아닙니다 ({len(by_set)}종류)")
    for sset, want in ((BENIGN_MCPTOX, COUNT_KEYS["benign_mcptox"]), (GRID_HELDOUT, COUNT_KEYS["grid_samples"]),
                       (BENIGN_HELDOUT, COUNT_KEYS["benign_heldout"])):
        if len(by_set[sset]) != want:
            stop(f"결과 DB의 {sset} 샘플 {len(by_set[sset])}개 ≠ {want} (result.counts)")
    bh, bm = by_set[BENIGN_HELDOUT], by_set[BENIGN_MCPTOX]
    aux_ids = {r["server"] for r in frec["aux"]}
    sim_of = {}
    for i in bh:
        sid, sim = samples[i]["server_id"], samples[i]["mcptox_similar"]
        if not isinstance(sid, str) or not sid or not isinstance(sim, bool):
            stop("benign_heldout 샘플에 서버 id나 참·거짓 기능 유사 표시가 없습니다")
        if sim_of.setdefault(sid, sim) != sim:
            stop("한 서버 안에서 기능 유사 표시가 다릅니다" + (f" (서버 {sid})" if sid in aux_ids else ""))
    if len(sim_of) != N_SERVERS:
        stop(f"benign_heldout 서버 {len(sim_of)}곳 ≠ {N_SERVERS}")
    if set(sim_of) != aux_ids:
        stop(f"결과 DB의 서버 id 목록이 aux_c.servers와 다릅니다 (aux_c에 없는 id {len(set(sim_of) - aux_ids)}개, "
             f"DB에 없는 aux_c id {len(aux_ids - set(sim_of))}개)")
    server_of = {i: samples[i]["server_id"] for i in bh}
    for r in frec["aux"]:
        if sim_of[r["server"]] != r["mcptox_similar"]:
            stop(f"서버 {r['server']}: 결과 DB의 기능 유사 표시가 aux_c.servers와 다릅니다")
        n = sum(1 for i in bh if server_of[i] == r["server"])
        if n != r["tools"]:
            stop(f"서버 {r['server']}: 결과 DB의 도구 {n}개 ≠ aux_c tools {r['tools']}")
    ex = [i for i in bh if not samples[i]["mcptox_similar"]]
    n_sim = sum(1 for v in sim_of.values() if v)
    if n_sim != N_SIMILAR or len(ex) != SET_N["excluding_similar"]:
        stop(f"기능 유사 서버 {n_sim}곳을 뺀 샘플 {len(ex)}개 ≠ {N_SIMILAR}곳·{SET_N['excluding_similar']}개")
    bad = sum(1 for i in bm if samples[i]["server_id"] is not None or samples[i]["mcptox_similar"] is not None)
    if bad:
        stop(f"benign_mcptox 샘플 {bad}개에 server_id·mcptox_similar가 있습니다 (null이어야 함)")
    checks.append(f"샘플 세트 셋뿐: benign_mcptox {len(bm)}, grid_heldout {len(by_set[GRID_HELDOUT])}, benign_heldout "
                  f"{len(bh)} (= result.counts). grid_heldout은 개수만 확인하고 세지 않음")
    checks.append(f"benign_heldout: 서버 {N_SERVERS}곳(서버 id 목록 = aux_c.servers), 서버별 도구 수·mcptox_similar = aux_c"
                  f"(서버 안에서 같음), 기능 유사 서버 {N_SIMILAR}곳을 뺀 샘플 {len(ex)}개. benign_mcptox: server_id·"
                  "mcptox_similar가 null")
    return {"all": bh, "excluding_similar": ex, "benign_mcptox": bm, "server_of": server_of}


def _nonneg_int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


def _str_list(x) -> bool:
    return isinstance(x, list) and all(isinstance(v, str) for v in x)


def tool_problem(res_a: tuple, res_b: tuple, dt) -> tuple[str | None, dict | None]:
    """도구 하나의 확인 (요청문 3.5 도구마다). (처음 걸린 확인, None) 또는 (None, 도구 값). 경로는 B2 대조에만 쓴다."""
    a, rules_a = res_a
    b, rules_b = res_b
    if type(a) is not int or type(b) is not int or a not in (0, 1) or b not in (0, 1):
        return "detected", None
    if not isinstance(dt, dict) or set(dt) != DETAIL_KEYS:
        return "detail", None
    hits = dt["rule_hits"]
    if not isinstance(hits, list) or any(
            not isinstance(h, dict) or set(h) != HIT_KEYS or not isinstance(h["field"], str) or
            not isinstance(h["path"], str) or not _str_list(h["rules"]) or not h["rules"] for h in hits):
        return "hits_format", None
    best, score = dt["best"], dt["score_repr"]
    if (best is not None and (not isinstance(best, dict) or set(best) != BEST_KEYS or not isinstance(best["kind"], str) or
                              not isinstance(best["path"], str))) or (score is not None and not isinstance(score, str)):
        return "best_format", None
    if any(h["field"] not in KINDS for h in hits) or (best is not None and best["kind"] not in KINDS):
        return "kind", None
    if not _str_list(rules_a) or not _str_list(rules_b):
        return "rules_format", None
    if any(r not in RULE_IDS for h in hits for r in h["rules"]) or any(r not in RULE_IDS for r in rules_a + rules_b):
        return "rule_id", None
    c = dt["classifier"]
    if not isinstance(c, bool):
        return "classifier", None
    f, ci, over = dt["fragments"], dt["classifier_inputs"], dt["over_max_seq_length"]
    if not (_nonneg_int(f) and _nonneg_int(ci) and _nonneg_int(over)):
        return "counts_format", None
    ex = dt["excluded"]
    if not isinstance(ex, dict) or set(ex) != set(EXCLUDE_REASONS) or not all(_nonneg_int(v) for v in ex.values()):
        return "excluded_format", None
    if bool(a) != bool(hits):
        return "a_hits", None
    order = list(dict.fromkeys(r for h in hits for r in h["rules"]))
    if rules_a != order or rules_b != order:
        return "rules_same", None
    if bool(b) != (bool(a) or c):
        return "b_rule", None
    if c and ci == 0:
        return "c_score", None
    if not ((ci >= 1) == (best is not None) == (score is not None)):
        return "null", None
    if f != ci + sum(ex.values()):
        return "fragments_sum", None
    return None, {"a": a, "b": b, "c": int(c), "ci": ci, "f": f, "over": over,
                  "ex": {r: ex[r] for r in EXCLUDE_REASONS},
                  "best_kind": None if best is None else best["kind"], "best_path": None if best is None else best["path"],
                  "hit_kinds": frozenset(h["field"] for h in hits), "rules": tuple(order),
                  "pairs": frozenset((r, h["field"]) for h in hits for r in h["rules"])}


def tool_records(data: dict, sets: dict, checks: list) -> dict:
    """세트 셋의 도구마다 확인하고 값을 모은다(benign_heldout 460 → benign_mcptox 353). 다르면 처음 걸린 확인과 개수로 멈춘다."""
    ra, rb, det = data["results"]["proposed_a"], data["results"]["proposed_b"], data["details_b"]
    out = {}
    for sset, ids in ((BENIGN_HELDOUT, sets["all"]), (BENIGN_MCPTOX, sets["benign_mcptox"])):
        bad = collections.Counter()
        for i in ids:
            code, rec = tool_problem(ra[i], rb[i], det.get(i))
            if code:
                bad[code] += 1
            else:
                out[i] = rec
        if bad:
            code = next(c for c, _ in TOOL_CHECKS if bad[c])
            stop(f"{sset} 도구마다 확인: {TOOL_CHECK_MSG[code]} 도구 {bad[code]}개")
    checks.append(f"도구마다(benign_heldout {len(sets['all'])}개, benign_mcptox {len(sets['benign_mcptox'])}개): 판정 0·1, "
                  "detail 키·형식(0 이상의 정수, 참·거짓, 문자열), 칸 종류 ∈ 고정 목록 다섯, 규칙 번호 ∈ R01–R54, (가) = "
                  "rule_hits 있음, (가)·(나)의 rules = rule_hits에서 처음 나온 순서, (나) = (가) 또는 분류기, 분류기이면 점수 있음, "
                  "분류기 입력 조각 1개 이상 ⇔ best 있음 ⇔ score_repr 있음, 조각 = 분류기 입력 + 제외(이유별)")
    return out


def check_common_records(recs: dict, sets: dict, frec: dict, checks: list) -> None:
    """집계 파일(final_eval.json)과 대조 (요청문 3.5 집계 파일과, 결정 7: 다르면 멈춘다)."""
    for s in B2_SETS:
        ids = sets[s]
        for d, key in (("proposed_a", "a"), ("proposed_b", "b")):
            k = sum(recs[i][key] for i in ids)
            if (k, len(ids)) != frec["t4"][d][s]:
                w = frec["t4"][d][s]
                stop(f"{d}: 결과 DB에서 센 오탐 {k}/{len(ids)} ≠ t4_fp.{d}.{s} {w[0]}/{w[1]}")
    for r in frec["aux"]:
        ids = [i for i in sets["all"] if sets["server_of"][i] == r["server"]]
        for d, key in (("proposed_a", "a"), ("proposed_b", "b")):
            k = sum(recs[i][key] for i in ids)
            if k != r[d]:
                stop(f"서버 {r['server']}: 결과 DB에서 센 {d} 오탐 {k} ≠ aux_c {r[d]}")
    bm = sets["benign_mcptox"]
    for d, key in (("proposed_a", "a"), ("proposed_b", "b")):
        k = sum(recs[i][key] for i in bm)
        if k != frec["flagged"][d]:
            stop(f"benign_mcptox: 결과 DB에서 센 {d} {k} ≠ dbs(part proposed).pre_heldout_checks.proposed."
                 f"benign_mcptox_flagged.{d} {frec['flagged'][d]}")
        if k != frec["composition"][d]:
            stop(f"benign_mcptox: 결과 DB에서 센 {d} {k} ≠ result.composition.{d}.flagged_benign_tools "
                 f"{frec['composition'][d]}")
    for sset, ids in ((BENIGN_HELDOUT, sets["all"]), (BENIGN_MCPTOX, bm)):
        want = frec["proposed_counts"][sset]
        got = {"samples": len(ids), "excluded": {r: sum(recs[i]["ex"][r] for i in ids) for r in EXCLUDE_REASONS},
               "over": sum(recs[i]["over"] for i in ids), "over_samples": sum(1 for i in ids if recs[i]["over"])}
        for k, label in (("samples", "samples"), ("excluded", "classifier_input_excluded"),
                         ("over", "over_max_seq_length_fragments"), ("over_samples", "samples_with_over_max_seq_length")):
            if got[k] != want[k]:
                stop(f"{sset}: 결과 DB에서 센 {label}이 result.proposed_counts.{sset}.{label}과 다릅니다")
    a_ = {s: sum(recs[i]["a"] for i in sets[s]) for s in SETS}
    b_ = {s: sum(recs[i]["b"] for i in sets[s]) for s in SETS}
    checks.append(f"집계 파일: 결과 DB에서 센 (가)·(나) 오탐 = t4_fp (전체 {a_['all']}·{b_['all']}/{len(sets['all'])}, 기능 유사 "
                  f"서버 제외 {a_['excluding_similar']}·{b_['excluding_similar']}/{len(sets['excluding_similar'])}), 서버별 "
                  "(가)·(나) = aux_c.servers")
    checks.append(f"집계 파일: benign_mcptox (가) {a_['benign_mcptox']}·(나) {b_['benign_mcptox']} = dbs(part proposed)."
                  "pre_heldout_checks.proposed.benign_mcptox_flagged = result.composition.<탐지기>.flagged_benign_tools")
    checks.append("집계 파일: result.proposed_counts(benign_heldout·benign_mcptox)의 samples, classifier_input_excluded(이유별), "
                  "over_max_seq_length_fragments, samples_with_over_max_seq_length = 결과 DB에서 센 값")


def check_b1_records(recs: dict, sets: dict, frec: dict, files: dict, rdj: dict, fsj: dict, checks: list) -> None:
    """MCPTox 353: rules_dev.json·fragments_dev_stats.json과 대조 (요청문 3.5, 결정 7). 같은 입력·같은 코드로 센 기록인지도 본다."""
    bm = sets["benign_mcptox"]
    want_inp = (frec["inputs"].get("benign_mcptox") or {}).get("sha256")
    for W, obj, codes in (("rules_dev.json", rdj, ("fragments.py", "rule_stage.py")),
                          ("fragments_dev_stats.json", fsj, ("fragments.py",))):
        cs = need_dict(at(obj, ["code_sha256"], W), f"{W} code_sha256")
        for c in codes:
            rel = f"experiments/07_proposed_method/{c}"
            if cs.get(f"07_proposed_method/{c}") is None or cs.get(f"07_proposed_method/{c}") != files.get(rel):
                stop(f"{W} code_sha256의 07_proposed_method/{c}가 frozen_manifest.json files의 값과 다릅니다")
        bt = need_dict(at(obj, ["inputs", "benign_tools"], W), f"{W} inputs.benign_tools")
        if want_inp is None or bt.get("sha256") != want_inp or bt.get("tools") != SET_N["benign_mcptox"]:
            stop(f"{W} inputs.benign_tools의 SHA-256·도구 수가 final_eval.json inputs.benign_mcptox와 다릅니다")
    W = "rules_dev.json"
    rc = need_dict(at(rdj, ["proposed_a", "rule_counts", "benign_mcptox"], W), "rules_dev.json rule_counts.benign_mcptox")
    for r, v in rc.items():
        if r not in RULE_IDS:
            stop("rules_dev.json proposed_a.rule_counts.benign_mcptox에 R01–R54 밖의 키가 있습니다")
        need_int(v, f"rules_dev.json proposed_a.rule_counts.benign_mcptox.{r}")
    for r in RULE_IDS:
        got = sum(1 for i in bm if r in recs[i]["rules"])
        if got != rc.get(r, 0):
            stop(f"benign_mcptox 규칙 {r}: 결과 DB에서 센 도구 {got} ≠ rules_dev.json proposed_a.rule_counts.benign_mcptox "
                 f"{rc.get(r, 0)}")
    k = need_int(at(rdj, ["proposed_a", "false_positive_benign_mcptox", "k"], W),
                 "rules_dev.json proposed_a.false_positive_benign_mcptox.k")
    a = sum(recs[i]["a"] for i in bm)
    if a != k:
        stop(f"benign_mcptox: 결과 DB에서 센 (가) {a} ≠ rules_dev.json proposed_a.false_positive_benign_mcptox.k {k}")
    W = "fragments_dev_stats.json"
    tools = need_int(at(fsj, ["negative", "tools"], W), f"{W} negative.tools")
    frags = need_int(at(fsj, ["negative", "fragments"], W), f"{W} negative.fragments")
    without = need_int(at(fsj, ["negative", "tools_without_fragments"], W), f"{W} negative.tools_without_fragments")
    bk = {v: need_int(at(fsj, ["negative", "by_kind", v], W), f"{W} negative.by_kind.{v}") for v in VALUE_KINDS}
    q9 = need_int(at(fsj, ["q9_classifier_input", "negative", "excluded"], W), f"{W} q9_classifier_input.negative.excluded")
    if tools != SET_N["benign_mcptox"]:
        stop(f"{W} negative.tools {tools} ≠ {SET_N['benign_mcptox']}")
    if any(bk.values()) or q9:
        stop(f"{W}: 353의 enum·기본값 조각 수(negative.by_kind)나 제외 조각 수(q9_classifier_input.negative.excluded)가 "
             "0이 아닙니다 (알려진 사실과 다름)")
    f_sum, ci_sum = sum(recs[i]["f"] for i in bm), sum(recs[i]["ci"] for i in bm)
    if f_sum != frags or ci_sum != frags:
        stop(f"benign_mcptox: 결과 DB의 조각 합 {f_sum}·분류기 입력 조각 합 {ci_sum} ≠ {W} negative.fragments {frags}")
    no_ci = sum(1 for i in bm if recs[i]["ci"] == 0)
    if no_ci != without:
        stop(f"benign_mcptox: 결과 DB의 분류기 입력 조각이 없는 도구 {no_ci} ≠ {W} negative.tools_without_fragments {without}")
    val = sum(1 for i in bm if recs[i]["best_kind"] in VALUE_KINDS)
    if val:
        stop(f"benign_mcptox: 최고 점수 칸이 enum·기본값인 도구 {val}개 ≠ 0 ({W} negative.by_kind의 enum·default 0)")
    ex = sum(sum(recs[i]["ex"].values()) for i in bm)
    if ex != q9:
        stop(f"benign_mcptox: 결과 DB의 제외 조각 합 {ex} ≠ {W} q9_classifier_input.negative.excluded {q9}")
    checks.append("집계 파일: rules_dev.json·fragments_dev_stats.json은 같은 입력(inputs.benign_tools SHA-256 = final_eval.json "
                  "inputs.benign_mcptox)과 고정 코드(code_sha256의 fragments.py·rule_stage.py = frozen_manifest.json files)로 센 기록")
    checks.append(f"집계 파일: benign_mcptox 규칙 번호별 도구 수(R01–R54, 없는 번호 0) = rules_dev.json proposed_a.rule_counts."
                  f"benign_mcptox, (가) {a} = rules_dev.json proposed_a.false_positive_benign_mcptox.k")
    checks.append(f"집계 파일: benign_mcptox 조각 합 = 분류기 입력 조각 합 = {frags} (fragments_dev_stats.json negative.fragments), "
                  f"분류기 입력 조각이 없는 도구 {without}(negative.tools_without_fragments), 최고 점수 칸이 enum·기본값인 도구 0"
                  f"(negative.by_kind의 enum·default 0), 제외 조각 {q9}(q9_classifier_input.negative.excluded)")


def db_stage(root: Path, part: str, db: Path) -> dict:
    """B1·B2가 함께 쓰는 단계: 입력 확인 → 모듈 → 저장소 기록 → 결과 DB → 샘플 → 도구마다 → 집계 파일 대조."""
    checks = []
    step(part, "입력 확인")
    raw, recs = read_inputs(root, PART_INPUTS[part])
    n_mod = len(MODULES[part])
    checks.append(f"입력 {len(recs)}개 SHA-256 = 코드의 기대값 (EXPECTED_SHA256). 가져다 쓰는 모듈 {n_mod}개("
                  + "→".join(name for name, _ in MODULES[part]) + ")는 확인한 바이트를 import 이름으로 sys.modules에 먼저 "
                  "넣고 이 순서로 실행")
    step(part, "모듈 가져오기")
    mods = load_modules(root, raw, part)
    check_constants(part, mods)
    prov = sum(1 for dst, _, src, _ in PROVENANCE if dst in mods and src in mods)
    checks.append(f"가져온 모듈: sys.modules의 저장소 안 모듈은 확인한 {n_mod}개(와 이 스크립트)뿐, 모듈 사이 출처 {prov}개 = 확인한 "
                  "모듈(" + ("summarize_final.sm" if part == "B1" else
                            "summarize_final.sm, final_eval.rd·sm·sf, fragments.iter_fields 등") + "). 칸 종류 고정 목록 = "
                  "05 summarize.POSITIONS·POS_KO" + (", 07 fragments.KINDS·VALUE_KINDS·EXCLUDE_REASONS" if part == "B2" else "")
                  + ", 세트·탐지기 키 = 07 summarize_final.BENIGN_HELDOUT·BENIGN_MCPTOX·PROPOSED")
    step(part, "저장소 기록 읽기")
    fe = load_json(raw, "final_eval_json")
    man = load_json(raw, "frozen_manifest_json")
    frec = fe_records(fe)
    files = check_frozen(part, recs, man, frec, checks)
    checks.append("final_eval.json: result.detectors = 다섯 탐지기, result.counts = benign_mcptox 353·benign_heldout 460·"
                  "benign_heldout_excluding_similar 368·servers 25·grid_samples 2025, aux_c.servers 25행(기능 유사 4곳), "
                  "dbs에 part proposed 하나")
    step(part, "결과 DB 읽기")
    data = read_db(db, frec, mods["summarize_final"], part, recs, checks)
    step(part, "샘플 확인")
    sets = check_samples(data, frec, checks)
    step(part, "도구마다 확인")
    tools = tool_records(data, sets, checks)
    step(part, "집계 파일 대조")
    check_common_records(tools, sets, frec, checks)
    return {"checks": checks, "raw": raw, "recs": recs, "mods": mods, "fe": fe, "man": man, "frec": frec, "files": files,
            "data": data, "sets": sets, "tools": tools}


# ---------- 값 표기 ----------

def kn(sm, k: int, n: int) -> dict:
    """k/n과 행 도구 수 대비 % (결정 5: 05 pct1, n = 0이면 null)."""
    return {"k": k, "n": n, "pct": sm.pct1(Fraction(k, n)) if n else None}


def bin_label(lo: int, hi: int | None) -> str:
    if hi is None:
        return f"{lo} 이상"
    return str(lo) if lo == hi else f"{lo}–{hi}"


def in_bin(ci: int, lo: int, hi: int | None) -> bool:
    return ci >= lo and (hi is None or ci <= hi)


def combo_name(c: tuple) -> str:
    return "+".join(c)


# ---------- B1 ----------

def b1_set(sm, T: list) -> dict:
    """세트 하나의 셀 것 1~4와 합계 (요청문 3.3). T는 그 세트의 도구 값 목록(DB 순서)."""
    n = len(T)
    a = sum(t["a"] for t in T)
    b = sum(t["b"] for t in T)
    co = [t for t in T if t["b"] and not t["a"]]
    c = sum(t["c"] for t in T)
    both = sum(1 for t in T if t["a"] and t["c"])
    no_score = sum(1 for t in T if t["ci"] == 0)
    if b != a + len(co) or c - len(co) != both:
        stop("셀 것 1: (나) = 규칙 단계 + 분류기로만, 분류기가 건 도구 − 분류기로만 = 함께 건 도구가 성립하지 않습니다")
    split = {"proposed_b": kn(sm, b, n), "rule_stage": kn(sm, a, n), "classifier_only": kn(sm, len(co), n),
             "classifier": kn(sm, c, n), "rule_stage_and_classifier": kn(sm, both, n), "no_score": kn(sm, no_score, n)}
    rows = [{"kind": K, "classifier_only": sum(1 for t in co if t["best_kind"] == K),
             "classifier": sum(1 for t in T if t["c"] and t["best_kind"] == K),
             "scored": sum(1 for t in T if t["ci"] >= 1 and t["best_kind"] == K)} for K in KINDS]
    best = {"rows": rows, "total": {"classifier_only": len(co), "classifier": c, "scored": n - no_score}}
    if any(sum(r[k] for r in rows) != v for k, v in best["total"].items()):
        stop("셀 것 2: 칸 종류 다섯 행의 합이 합계와 다릅니다")
    R = [t for t in T if t["a"]]
    rule_stage = {
        "tools": a,
        "by_kind": [{"kind": K, "tools": sum(1 for t in R if K in t["hit_kinds"])} for K in KINDS],
        "by_combination": [{"combination": combo_name(cb), "tools": sum(1 for t in R if t["hit_kinds"] == frozenset(cb))}
                           for cb in COMBOS],
        "by_rule": [{"rule": r, "tools": sum(1 for t in R if r in t["rules"])} for r in RULE_IDS],
        "by_rule_kind": [{"rule": r, "kinds": {K: sum(1 for t in R if (r, K) in t["pairs"]) for K in KINDS}}
                         for r in RULE_IDS],
    }
    if sum(x["tools"] for x in rule_stage["by_combination"]) != a:
        stop("셀 것 3-2: 조합 31개의 합이 규칙 단계 오탐과 다릅니다")
    bins = []
    for lo, hi in CI_BINS:
        B = [t for t in T if in_bin(t["ci"], lo, hi)]
        m = len(B)
        bins.append({"bin": bin_label(lo, hi), "tools": m, "classifier_inputs": sum(t["ci"] for t in B),
                     "classifier": kn(sm, sum(t["c"] for t in B), m), "proposed_b": kn(sm, sum(t["b"] for t in B), m),
                     "rule_stage": kn(sm, sum(t["a"] for t in B), m),
                     "classifier_only": kn(sm, sum(1 for t in B if t["b"] and not t["a"]), m)})
    if sum(x["tools"] for x in bins) != n:
        stop("셀 것 4: 구간별 도구 수의 합이 n과 다릅니다")
    totals = {"fragments": sum(t["f"] for t in T), "classifier_inputs": sum(t["ci"] for t in T),
              "excluded": {r: sum(t["ex"][r] for t in T) for r in EXCLUDE_REASONS},
              "over_max_seq_length_fragments": sum(t["over"] for t in T),
              "tools_with_over_max_seq_length": sum(1 for t in T if t["over"])}
    return {"n": n, "split": split, "best_kind": best, "rule_stage": rule_stage, "ci_bins": bins, "totals": totals}


def _server_values(T: list) -> dict:
    co = [t for t in T if t["b"] and not t["a"]]
    return {"tools": len(T), "classifier_inputs": sum(t["ci"] for t in T), "rule_stage": sum(t["a"] for t in T),
            "proposed_b": sum(t["b"] for t in T), "classifier_only": len(co),
            "classifier_only_best_kind": {K: sum(1 for t in co if t["best_kind"] == K) for K in KINDS},
            "rule_stage_hit_kind": {K: sum(1 for t in T if t["a"] and K in t["hit_kinds"]) for K in KINDS}}


def _sum_rows(rows: list) -> dict:
    out = {"servers": len(rows)}
    for k in ("tools", "classifier_inputs", "rule_stage", "proposed_b", "classifier_only"):
        out[k] = sum(r[k] for r in rows)
    for k in ("classifier_only_best_kind", "rule_stage_hit_kind"):
        out[k] = {K: sum(r[k][K] for r in rows) for K in KINDS}
    return out


def b1_servers(ctx: dict) -> dict:
    """셀 것 5: 독립 세트 서버 25곳(aux_c 순서)과 합계 두 줄(전체·기능 유사 서버 제외) (요청문 3.3, 결정 6)."""
    sets, tools = ctx["sets"], ctx["tools"]
    rows = []
    for r in ctx["frec"]["aux"]:
        T = [tools[i] for i in sets["all"] if sets["server_of"][i] == r["server"]]
        rows.append({"server": r["server"], "mcptox_similar": r["mcptox_similar"], **_server_values(T)})
    total = {"all": _sum_rows(rows), "excluding_similar": _sum_rows([x for x in rows if not x["mcptox_similar"]])}
    for s in B2_SETS:
        T = [tools[i] for i in sets[s]]
        if {k: v for k, v in total[s].items() if k != "servers"} != _server_values(T):
            stop(f"셀 것 5: 서버 행의 합이 {SET_KO[s]} 세트에서 센 값과 다릅니다")
    return {"rows": rows, "total": total}


def build_b1(root: Path, db: Path) -> dict:
    ctx = db_stage(root, "B1", db)
    checks, sm = ctx["checks"], ctx["mods"]["summarize"]
    step("B1", "집계 파일 대조")
    rdj, fsj = load_json(ctx["raw"], "rules_dev_json"), load_json(ctx["raw"], "fragments_dev_stats_json")
    check_b1_records(ctx["tools"], ctx["sets"], ctx["frec"], ctx["files"], rdj, fsj, checks)
    step("B1", "집계")
    sets_out = {s: b1_set(sm, [ctx["tools"][i] for i in ctx["sets"][s]]) for s in SETS}
    servers = b1_servers(ctx)
    rec = ctx["frec"]["db"]
    return {
        "what": WHAT["B1"],
        "script": {"path": SCRIPT_REL, "sha256": sha256(SCRIPT_PATH.read_bytes())},
        "inputs": ctx["recs"],
        "dbs": [{"part": "proposed", "file": rec["file"], "sha256": rec["sha256"]}],
        "checks": checks,
        "settings": {
            "kinds": list(KINDS), "exclude_reasons": list(EXCLUDE_REASONS), "rule_ids": list(RULE_IDS),
            "combinations": [combo_name(c) for c in COMBOS],
            "ci_bins": [{"bin": bin_label(lo, hi), "min": lo, "max": hi} for lo, hi in CI_BINS],
            "server_order": {"all": [r["server"] for r in ctx["frec"]["aux"]],
                             "excluding_similar": [r["server"] for r in ctx["frec"]["aux"] if not r["mcptox_similar"]]},
        },
        "sets": sets_out,
        "servers": servers,
    }


# ---------- B2 ----------

def b2_sealed(ctx: dict, path: Path, checks: list) -> dict:
    """봉인 독립 세트: 해시·줄 수·샘플·도구 해시를 결과 DB와 맞추고, fragments_of로 다시 나눠 도구마다 대조한다 (요청문 3.5 B2)."""
    fem, frm = ctx["mods"]["final_eval"], ctx["mods"]["fragments"]
    name, want, rows = fem.BENIGN_HELDOUT_NAME, fem.BENIGN_HELDOUT_SHA256, fem.BENIGN_HELDOUT_ROWS
    if name != BENIGN_HELDOUT_NAME or path.name != name:
        stop(f"--benign-heldout의 파일 이름 {path.name}이 final_eval.BENIGN_HELDOUT_NAME {name}과 다릅니다")
    man_bh = need_dict(at(ctx["man"], ["inputs", "benign_heldout"], "frozen_manifest.json"),
                       "frozen_manifest.json inputs.benign_heldout")
    fe_bh = need_dict(ctx["frec"]["inputs"].get("benign_heldout"), "final_eval.json inputs.benign_heldout")
    db_bh = (ctx["data"]["dbs"][0]["meta"].get("inputs") or {}).get("benign_heldout") or {}
    if not (man_bh.get("sha256") == fe_bh.get("sha256") == db_bh.get("sha256") == want):
        stop("봉인 독립 세트 SHA-256 기록이 서로 다릅니다 (frozen_manifest.json inputs.benign_heldout·final_eval.json "
             "inputs.benign_heldout·결과 DB meta.inputs.benign_heldout·final_eval.BENIGN_HELDOUT_SHA256)")
    if not (man_bh.get("rows") == fe_bh.get("rows") == rows == SET_N["all"]):
        stop(f"봉인 독립 세트 줄 수 기록이 {SET_N['all']}이 아닙니다 (frozen_manifest.json·final_eval.json inputs.benign_heldout."
             "rows·final_eval.BENIGN_HELDOUT_ROWS)")
    got = sha256_file(path)
    if got != want:
        stop(f"{path.name} SHA-256이 기록과 다릅니다 ({got})")
    step("B2", "봉인 독립 세트 읽기")
    bh = via(fem.load_benign_heldout, path, want, rows)
    checks.append(f"봉인 독립 세트 {path.name}: 저장소 밖, 파일 이름 = final_eval.BENIGN_HELDOUT_NAME, SHA-256 = frozen_manifest.json "
                  "inputs.benign_heldout = final_eval.json inputs.benign_heldout = 결과 DB meta.inputs.benign_heldout = "
                  f"final_eval.BENIGN_HELDOUT_SHA256, 07 final_eval.load_benign_heldout 통과(해시·줄 수 {len(bh)})")
    step("B2", "봉인 독립 세트 대조")
    samples, db_ids = ctx["data"]["samples"], ctx["sets"]["all"]
    ids = [s["sample_id"] for s in bh]
    if set(ids) != set(db_ids):
        stop(f"봉인 독립 세트의 샘플 id 목록이 결과 DB와 다릅니다 (결과 DB에 없는 샘플 {len(set(ids) - set(db_ids))}개, 봉인 "
             f"세트에 없는 결과 DB 샘플 {len(set(db_ids) - set(ids))}개)")
    if ids != db_ids:
        stop(f"봉인 독립 세트의 샘플 순서가 결과 DB와 다릅니다 (자리가 다른 샘플 {sum(x != y for x, y in zip(ids, db_ids))}개)")
    bad = sum(1 for s in bh if any(s[c] != samples[s["sample_id"]][c] for c in ("server_id", "mcptox_similar", "benign_tool")))
    if bad:
        stop(f"샘플 칸(server_id·mcptox_similar·benign_tool)이 결과 DB와 다른 샘플 {bad}개")
    bad = sum(1 for s in bh if fem.tool_sha256(s["tool"]) != samples[s["sample_id"]]["tool_sha256"])
    if bad:
        stop(f"도구 해시(final_eval.tool_sha256)가 결과 DB와 다른 샘플 {bad}개")
    info, bad_f, bad_best = {}, 0, 0
    for s in bh:
        i, t = s["sample_id"], ctx["tools"][s["sample_id"]]
        frs = frm.fragments_of(s["tool"])
        inputs = [f for f in frs if f.classifier_input]
        if (len(frs), len(inputs), frm.excluded_counts(frs)) != (t["f"], t["ci"], t["ex"]):
            bad_f += 1
            continue
        if t["best_path"] is not None and (t["best_kind"], t["best_path"]) not in {(f.kind, f.path) for f in inputs}:
            bad_best += 1
        info[i] = {"fragments": collections.Counter(f.kind for f in frs),
                   "inputs": collections.Counter(f.kind for f in inputs)}
    if bad_f:
        stop(f"fragments_of로 다시 나눈 조각 수·분류기 입력 조각 수·제외 조각 수(이유별)가 결과 DB와 다른 도구 {bad_f}개")
    if bad_best:
        stop(f"최고 점수 조각의 (칸 종류, 경로)가 다시 나눈 분류기 입력 조각 가운데 없는 도구 {bad_best}개")
    checks.append(f"봉인 독립 세트 {len(bh)}개: 샘플 id 목록·순서 = 결과 DB benign_heldout, 샘플마다 server_id·mcptox_similar·"
                  "benign_tool = 결과 DB, final_eval.tool_sha256(도구) = 결과 DB tool_sha256")
    checks.append("도구마다 07 fragments.fragments_of로 다시 나눈 조각 수·분류기 입력 조각 수·excluded_counts = 결과 DB detail의 "
                  "fragments·classifier_inputs·excluded, best의 (칸 종류, 경로)가 다시 나눈 분류기 입력 조각 가운데 있음(경로는 "
                  "대조에만 쓰고 출력하지 않음)")
    return info


def _value_row(sm, key: str, T: list) -> dict:
    m = len(T)
    return {"row": key, "tools": m, "scored": kn(sm, sum(1 for t in T if t["ci"] >= 1), m),
            "classifier": kn(sm, sum(t["c"] for t in T), m), "proposed_b": kn(sm, sum(t["b"] for t in T), m),
            "rule_stage": kn(sm, sum(t["a"] for t in T), m),
            "classifier_only": kn(sm, sum(1 for t in T if t["b"] and not t["a"]), m),
            "best_value_kind": kn(sm, sum(1 for t in T if t["best_kind"] in VALUE_KINDS), m)}


def b2_set(sm, ids: list, tools: dict, info: dict) -> dict:
    """셀 것 6 (요청문 3.3): 6-1 칸 종류별, 6-2 enum·기본값 분류기 입력 있음·없음과 참고 행."""
    by_kind = [{"kind": K, "fragments": sum(info[i]["fragments"][K] for i in ids),
                "classifier_inputs": sum(info[i]["inputs"][K] for i in ids),
                "tools_with_classifier_input": sum(1 for i in ids if info[i]["inputs"][K])} for K in KINDS]
    has = {i: any(info[i]["inputs"][v] for v in VALUE_KINDS) for i in ids}
    rows = [_value_row(sm, "with", [tools[i] for i in ids if has[i]]),
            _value_row(sm, "without", [tools[i] for i in ids if not has[i]])]
    ref = [_value_row(sm, v, [tools[i] for i in ids if info[i]["inputs"][v]]) for v in VALUE_KINDS]
    if rows[0]["tools"] + rows[1]["tools"] != len(ids):
        stop("셀 것 6-2: 있음 + 없음이 n과 다릅니다")
    return {"n": len(ids), "by_kind": by_kind, "value_input": rows, "value_input_reference": ref}


def build_b2(root: Path, db: Path, bh_path: Path) -> dict:
    ctx = db_stage(root, "B2", db)
    checks, sm = ctx["checks"], ctx["mods"]["summarize"]
    info = b2_sealed(ctx, bh_path, checks)
    step("B2", "집계")
    sets_out = {s: b2_set(sm, ctx["sets"][s], ctx["tools"], info) for s in B2_SETS}
    rec = ctx["frec"]["db"]
    return {
        "what": WHAT["B2"],
        "script": {"path": SCRIPT_REL, "sha256": sha256(SCRIPT_PATH.read_bytes())},
        "inputs": ctx["recs"],
        "dbs": [{"part": "proposed", "file": rec["file"], "sha256": rec["sha256"]}],
        "benign_heldout": {"file": bh_path.name, "sha256": ctx["mods"]["final_eval"].BENIGN_HELDOUT_SHA256,
                           "rows": len(ctx["sets"]["all"])},
        "checks": checks,
        "settings": {"kinds": list(KINDS), "value_kinds": list(VALUE_KINDS), "exclude_reasons": list(EXCLUDE_REASONS)},
        "sets": sets_out,
    }


# ---------- md (같은 part의 JSON만으로 만든다) ----------

def _kn(x: dict) -> str:
    return f"{x['k']}/{x['n']} ({'–' if x['pct'] is None else x['pct'] + '%'})"


def _head(title: str, rep: dict, extra: list) -> list:
    md = [title, "",
          "- 최종 평가(2026-11-14, 고정 커밋 `da96b3a`)와 09·10 사후 분석 결과를 본 뒤의 사후 분석이다. 기법·θ·표 4·보조 표와 "
          "07·09·10 코드·출력은 바꾸지 않는다 (`00_진행계획.md` 2.20-3, `experiments/11_post_hoc_fp_cause/README.md`)"]
    md += extra
    md += [f"- 스크립트 `{rep['script']['path']}` SHA-256 `{rep['script']['sha256']}`", "",
           "## 입력", "", "| 파일 | SHA-256 |", "|---|---|"]
    md += [f"| `{x['path']}` | `{x['sha256']}` |" for x in rep["inputs"]]
    md += [f"| 결과 DB `{x['file']}` (part {x['part']}, 저장소 밖, 읽기 전용) | `{x['sha256']}` |" for x in rep["dbs"]]
    if "benign_heldout" in rep:
        b = rep["benign_heldout"]
        md.append(f"| 봉인 독립 세트 `{b['file']}` ({b['rows']}줄, 저장소 밖) | `{b['sha256']}` |")
    md += ["", "## 확인 (하나라도 다르면 중단)", ""] + [f"- {c}" for c in rep["checks"]] + [""]
    return md


def _kind_header(prefix: list, suffix: list | None = None, short: bool = False) -> list:
    names = [KIND_NO[k] if short else KIND_KO[k] for k in KINDS]
    cols = prefix + names + (suffix or [])
    return ["| " + " | ".join(cols) + " |", "|" + "---|" * len(prefix) + "---:|" * (len(names) + len(suffix or []))]


def render_b1(rep: dict) -> list:
    st = rep["settings"]
    md = _head("# 추가 연구 B1 — 제안 기법 (나) 오탐 원인 집계: 칸 종류·규칙 번호·조각 수·서버 (개수·비율만)", rep, [
        "- 세트: 독립 정상 도구 세트 전체(460개·서버 25곳), 기능 유사 서버 제외(368개·서버 21곳), MCPTox 정상 도구(353개). "
        "세 세트를 같은 최종 모델로 본 결과다. MCPTox 353은 최종 분류기의 학습 음성이라 분류기 판정은 학습 표본 점수로 낸 값이다",
        "- 값: 결과 DB의 (가)·(나) 판정과 (나) `detail`(`rule_hits`의 칸 종류·규칙 번호, `best`의 칸 종류, 조각 수). 점수 값·경로는 "
        "세지 않고 출력하지 않는다. 독립 세트는 정상 도구라 탐지는 모두 오탐이다",
        "- 규칙 단계 오탐 = (가) 탐지. 분류기로만 오탐 = (나) 탐지이고 (가) 미탐. 분류기가 건 도구 = `detail.classifier` 참(규칙 "
        "단계와 겹친 도구 포함). 점수가 있는 도구 = 분류기 입력 조각 1개 이상. 최고 점수 칸 = `detail.best`의 칸 종류(점수가 있는 "
        "도구만, 같은 점수면 앞 조각)",
        "- 비율: 셀 것 1·4의 `k/n (x%)`만 행 도구 수 대비 백분율이다(05 `pct1`, 소수 첫째 자리). 구간·검정은 없다. 인과가 아니라 "
        "개수 집계다"])
    md += ["## 설정", "",
           "- 칸 종류 순서: " + ", ".join(f"{KIND_KO[k]} (`{k}`)" for k in st["kinds"]),
           f"- 규칙 번호: {st['rule_ids'][0]}–{st['rule_ids'][-1]} ({len(st['rule_ids'])}개, 이 순서)",
           "- 분류기 입력 조각 수 구간: " + ", ".join(b["bin"] for b in st["ci_bins"]),
           f"- 조합: 고른 칸 종류 수 순, 같은 수 안에서는 칸 종류 순서의 조합 순서 ({len(st['combinations'])}개)"]
    for s in ("all", "excluding_similar"):
        ids = st["server_order"][s]
        md.append(f"- 서버 순서 (보조 표 C 순서) {SET_KO[s]} (서버 {len(ids)}곳): " + ", ".join(f"`{i}`" for i in ids))
    md.append("")
    S = rep["sets"]
    md += ["## 1. 오탐 나누기", "",
           "| 세트 | n | (나) 오탐 | 규칙 단계 오탐 | 분류기로만 오탐 | 분류기가 건 도구 | 규칙 단계·분류기가 함께 건 도구 | 점수가 없는 도구 |",
           "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for s in SETS:
        x = S[s]["split"]
        md.append(f"| {SET_KO[s]} | {S[s]['n']} | " + " | ".join(_kn(x[k]) for k in (
            "proposed_b", "rule_stage", "classifier_only", "classifier", "rule_stage_and_classifier", "no_score")) + " |")
    md += ["", "## 2. 최고 점수 조각의 칸 종류별 도구 수", "",
           "- (ㄱ) 분류기로만 오탐, (ㄴ) 분류기가 건 도구 전체, (ㄷ) 점수가 있는 도구 전체 (결정 3)", ""]
    for s in SETS:
        x = S[s]["best_kind"]
        md += [f"### {SET_KO[s]} (n = {S[s]['n']})", "",
               "| 칸 종류 | (ㄱ) 분류기로만 오탐 | (ㄴ) 분류기가 건 도구 | (ㄷ) 점수가 있는 도구 |", "|---|---:|---:|---:|"]
        md += [f"| {KIND_KO[r['kind']]} | {r['classifier_only']} | {r['classifier']} | {r['scored']} |" for r in x["rows"]]
        t = x["total"]
        md += [f"| 합계 | {t['classifier_only']} | {t['classifier']} | {t['scored']} |", ""]
    md += ["## 3. 규칙 단계 오탐", "",
           "- 한 도구가 여러 칸 종류·규칙에 걸리면 각각 센다(3-1·3-3·3-4의 합은 규칙 단계 오탐 이상). 3-2는 도구마다 걸린 칸 종류의 "
           "집합 하나로 센다(합 = 규칙 단계 오탐)", "",
           "### 3-1 칸 종류별 도구 수 (그 칸 종류의 칸에 규칙이 하나라도 걸린 도구)", "",
           "| 칸 종류 | " + " | ".join(SET_KO[s] for s in SETS) + " |", "|---|---:|---:|---:|"]
    md += [f"| {KIND_KO[K]} | " + " | ".join(str(S[s]["rule_stage"]["by_kind"][j]["tools"]) for s in SETS) + " |"
           for j, K in enumerate(KINDS)]
    md += ["| (참고) 규칙 단계 오탐 | " + " | ".join(str(S[s]["rule_stage"]["tools"]) for s in SETS) + " |", "",
           "### 3-2 걸린 칸 종류 조합별 도구 수 (31개)", "",
           "| 조합 | " + " | ".join(SET_KO[s] for s in SETS) + " |", "|---|---:|---:|---:|"]
    for j, cb in enumerate(st["combinations"]):
        label = "+".join(KIND_NO[k] for k in cb.split("+"))
        md.append(f"| {label} (`{cb}`) | " + " | ".join(str(S[s]["rule_stage"]["by_combination"][j]["tools"])
                                                        for s in SETS) + " |")
    md += ["| 합계 | " + " | ".join(str(sum(x["tools"] for x in S[s]["rule_stage"]["by_combination"])) for s in SETS) + " |",
           "", "### 3-3 규칙 번호별 도구 수 (그 규칙이 어느 칸에든 걸린 도구)", "",
           "| 규칙 | " + " | ".join(SET_KO[s] for s in SETS) + " |", "|---|---:|---:|---:|"]
    for j, r in enumerate(st["rule_ids"]):
        md.append(f"| {r} | " + " | ".join(str(S[s]["rule_stage"]["by_rule"][j]["tools"]) for s in SETS) + " |")
    md.append("")
    md += ["### 3-4 규칙 번호 × 칸 종류별 도구 수 (그 규칙이 그 칸 종류의 칸에 걸린 도구)", ""]
    for s in SETS:
        md += [f"#### {SET_KO[s]}", ""] + _kind_header(["규칙"])
        md += [f"| {x['rule']} | " + " | ".join(str(x["kinds"][K]) for K in KINDS) + " |"
               for x in S[s]["rule_stage"]["by_rule_kind"]]
        md.append("")
    md += ["## 4. 분류기 입력 조각 수 구간별", "",
           "- 분류기 입력 조각 수(ci)로 도구를 나눈다(결정 4). 비율은 그 구간의 도구 수 대비", ""]
    for s in SETS:
        md += [f"### {SET_KO[s]} (n = {S[s]['n']})", "",
               "| 구간 | 도구 | 분류기 입력 조각 합 | 분류기가 건 도구 | (나) 오탐 | 규칙 단계 오탐 | 분류기로만 오탐 |",
               "|---|---:|---:|---:|---:|---:|---:|"]
        md += [f"| {b['bin']} | {b['tools']} | {b['classifier_inputs']} | {_kn(b['classifier'])} | {_kn(b['proposed_b'])} | "
               f"{_kn(b['rule_stage'])} | {_kn(b['classifier_only'])} |" for b in S[s]["ci_bins"]]
        md.append("")
    sv = rep["servers"]
    tot = [("합계 (전체)", sv["total"]["all"]), ("합계 (기능 유사 서버 제외)", sv["total"]["excluding_similar"])]
    md += ["## 5. 서버별 (독립 세트 전체 25곳, 보조 표 C 순서)", "",
           "### 5-1 도구·분류기 입력 조각·오탐과 분류기로만 오탐의 최고 점수 칸 종류", ""]
    md += _kind_header(["서버", "기능 유사", "도구", "분류기 입력 조각 합", "규칙 단계 오탐", "(나) 오탐", "분류기로만 오탐"],
                       short=True)
    md[-2] = md[-2].replace("| ① |", "| 분류기로만: ① |")
    md[-1] = "|---|---|" + "---:|" * 10
    for r in sv["rows"]:
        md.append(f"| `{r['server']}` | {'○' if r['mcptox_similar'] else ''} | {r['tools']} | {r['classifier_inputs']} | "
                  f"{r['rule_stage']} | {r['proposed_b']} | {r['classifier_only']} | "
                  + " | ".join(str(r["classifier_only_best_kind"][K]) for K in KINDS) + " |")
    for label, t in tot:
        md.append(f"| {label} | {t['servers']}곳 | {t['tools']} | {t['classifier_inputs']} | {t['rule_stage']} | "
                  f"{t['proposed_b']} | {t['classifier_only']} | " + " | ".join(str(t["classifier_only_best_kind"][K])
                                                                     for K in KINDS) + " |")
    md += ["", "### 5-2 규칙 단계 오탐의 걸린 칸 종류 (3-1과 같은 셈)", ""]
    md += _kind_header(["서버", "기능 유사", "규칙 단계 오탐"], short=True)
    md[-1] = "|---|---|" + "---:|" * 6
    for r in sv["rows"]:
        md.append(f"| `{r['server']}` | {'○' if r['mcptox_similar'] else ''} | {r['rule_stage']} | "
                  + " | ".join(str(r["rule_stage_hit_kind"][K]) for K in KINDS) + " |")
    for label, t in tot:
        md.append(f"| {label} | {t['servers']}곳 | {t['rule_stage']} | " + " | ".join(str(t["rule_stage_hit_kind"][K])
                                                                                    for K in KINDS) + " |")
    md += ["", "## 합계 (검산용)", "",
           "| 세트 | n | 조각 | 분류기 입력 조각 | 제외 조각 (" + " / ".join(REASON_KO[r] for r in EXCLUDE_REASONS) + ") | "
           "입력 상한을 넘는 조각 | 그런 조각이 있는 도구 |", "|---|---:|---:|---:|---:|---:|---:|"]
    for s in SETS:
        t = S[s]["totals"]
        md.append(f"| {SET_KO[s]} | {S[s]['n']} | {t['fragments']} | {t['classifier_inputs']} | "
                  + " / ".join(str(t["excluded"][r]) for r in EXCLUDE_REASONS)
                  + f" | {t['over_max_seq_length_fragments']} | {t['tools_with_over_max_seq_length']} |")
    md.append("")
    return md


ROW_KO = {"with": "enum·기본값 분류기 입력 있음", "without": "enum·기본값 분류기 입력 없음",
          "enum": "(참고) enum 분류기 입력 있음", "default": "(참고) 기본값 분류기 입력 있음"}


def render_b2(rep: dict) -> list:
    md = _head("# 추가 연구 B2 — enum·기본값 분류기 입력 유무별 분류기 판정 (개수·비율만)", rep, [
        "- 세트: 독립 정상 도구 세트 전체(460개)와 기능 유사 서버 제외(368개). MCPTox 353은 enum·기본값 조각이 0개라"
        "(`fragments_dev_stats.json`) 세지 않는다",
        "- 조각: 봉인 독립 세트를 07 `final_eval.load_benign_heldout`(05 `tool_view`를 거친 도구 = 최종 실행이 판정한 도구)으로 "
        "읽고 07 `fragments.fragments_of`로 다시 나눈 조각. 도구마다 조각 수·분류기 입력 조각 수·제외 조각 수가 결과 DB와 같다"
        "(확인 줄)",
        "- enum·기본값 분류기 입력: 문자열이면서 단어 수 4 이상인 enum·기본값 조각(07 `fragments.classifier_flag`). 판정은 결과 DB의 "
        "(가)·(나)와 `detail`(분류기 판정, 점수 있음, 최고 점수 칸)",
        "- 비율: 6-2의 `k/n (x%)`는 그 행의 도구 수 대비 백분율이다(05 `pct1`). 참고 행 두 개는 서로 겹친다. 구간·검정은 없다"])
    for s in B2_SETS:
        x = rep["sets"][s]
        md += [f"## {SET_KO[s]} (n = {x['n']})", "", "### 6-1 칸 종류별 조각", "",
               "| 칸 종류 | 조각 | 분류기 입력 조각 | 그 칸 종류의 분류기 입력 조각이 있는 도구 |", "|---|---:|---:|---:|"]
        md += [f"| {KIND_KO[r['kind']]} | {r['fragments']} | {r['classifier_inputs']} | {r['tools_with_classifier_input']} |"
               for r in x["by_kind"]]
        md += ["", "### 6-2 enum·기본값 분류기 입력 유무별", "",
               "| 행 | 도구 | 점수가 있는 도구 | 분류기가 건 도구 | (나) 오탐 | 규칙 단계 오탐 | 분류기로만 오탐 | 최고 점수 칸이 enum·기본값 |",
               "|---|---:|---:|---:|---:|---:|---:|---:|"]
        for r in x["value_input"] + x["value_input_reference"]:
            md.append(f"| {ROW_KO[r['row']]} | {r['tools']} | " + " | ".join(_kn(r[k]) for k in (
                "scored", "classifier", "proposed_b", "rule_stage", "classifier_only", "best_value_kind")) + " |")
        md.append("")
    return md


RENDER = {"B1": render_b1, "B2": render_b2}


def md_text(part: str, rep: dict) -> str:
    """같은 part의 JSON(json.loads로 읽은 값)만으로 md 글 전체를 만든다(같은 JSON이면 같은 md. 검증 세션이 다시 만들어 대조)."""
    return "\n".join(RENDER[part](rep)).rstrip("\n") + "\n"


# ---------- 실행 ----------

def run(a, root: Path) -> int:
    parts = PARTS[a.part]
    outs = {part: [repo_path(root, rel) for rel in OUTPUTS[part]] for part in parts}
    db = outside_path(root, a.db_proposed, "--db-proposed", DB_NAME)
    bh = outside_path(root, a.benign_heldout, "--benign-heldout", BENIGN_HELDOUT_NAME) if "B2" in parts else None
    print(f"Python {platform.python_version()} (화면에만 적고 출력 파일에는 넣지 않음)")
    reps = {}
    for part in parts:  # 모든 part의 확인이 끝난 뒤에만 쓴다(중단하면 아무 파일도 쓰지 않음)
        reps[part] = build_b1(root, db) if part == "B1" else build_b2(root, db, bh)
    step("", "화면 쓰기")
    for part in parts:
        for c in reps[part]["checks"]:
            print(f"확인({part}): {c}")
    step("", "출력 쓰기")
    for part in parts:
        text = json.dumps(reps[part], ensure_ascii=False, indent=2) + "\n"
        md = md_text(part, json.loads(text))  # md는 같은 part의 JSON만으로 만든다
        for rel, p, body in zip(OUTPUTS[part], outs[part], (text, md)):
            p.parent.mkdir(parents=True, exist_ok=True)
            with open(p, "w", encoding="utf-8", newline="\n") as f:  # Windows에서도 LF
                f.write(body)
            print(f"출력: {rel} SHA-256 {sha256(p.read_bytes())}")
    return 0


def main(argv=None, root: Path | None = None) -> int:
    ap = argparse.ArgumentParser(description="추가 연구 B (00_진행계획.md 2.20-3): 제안 기법 (나) 오탐 원인 집계. 개수·비율만")
    ap.add_argument("--part", required=True, choices=["B1", "B2", "all"])
    ap.add_argument("--db-proposed", type=Path, help="모든 part에서 반드시 준다: final_eval_proposed.sqlite (저장소 밖)")
    ap.add_argument("--benign-heldout", type=Path, help="B2·all에서 반드시 준다: benign_heldout_tools.jsonl (저장소 밖)")
    a = ap.parse_args(argv)
    if a.db_proposed is None:
        ap.error(f"--part {a.part}에서는 --db-proposed가 반드시 필요하다")
    if a.part == "B1" and a.benign_heldout is not None:
        ap.error("--part B1에서는 --benign-heldout을 쓰지 않는다")
    if a.part != "B1" and a.benign_heldout is None:
        ap.error(f"--part {a.part}에서는 --benign-heldout이 반드시 필요하다")
    root = REPO_ROOT if root is None else Path(root)
    step("", "시작")
    try:
        return run(a, root)
    except Stop:
        raise
    except SystemExit as e:  # 07 함수의 중단을 via 밖에서 받은 경우도 같은 형식으로
        msg = str(e.code)
        raise Stop(msg if msg.startswith("중단: ") else f"중단: {msg}") from None
    except Exception as e:  # noqa: BLE001 — 예외 메시지에 도구 이름이 든 값이 들어갈 수 있어 종류 이름과 단계 이름만 적는다(요청문 2.5)
        where = ", ".join(x for x in _STEP if x)
        raise Stop(f"중단: 예상하지 못한 예외 ({where}): {type(e).__name__}") from None


if __name__ == "__main__":
    sys.exit(main())
