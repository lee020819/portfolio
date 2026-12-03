"""추가 연구 A: 탐지기 간 오탐률 차이 — 서버 단위 차이 구간(A1, 주)·도구 단위 McNemar(A2, 보조) (00_진행계획.md 2.20-2).

최종 평가(2026-11-14, 고정 커밋 da96b3a)와 09 사후 분석(2.19, 2026-11-25 실행·대조)의 결과를 본 뒤의 사후 분석이다.
기법·θ·표 4·보조 표와 09 코드·출력은 바꾸지 않는다. 출력과 화면에는 개수·비율·구간·p값과 보조 표 C에 이미 있는 서버 id만
쓴다(도구 이름·sample_id·case_id·benign_tool·문장·(나) detail 내용 없음). 정의·근거·실행 방법은 같은 폴더 README.md.

- A1 (주): 09와 같은 서버 단위 부트스트랩 추출(09 bootstrap. 시드·B는 인자로 받지 않고 09 출력 settings에서 읽음)로,
  반복마다 (X 오탐 합 − Y 오탐 합, 도구 합)을 만들고 09 interval(Fraction 안정 정렬, ⌈0.025B⌉·⌈0.975B⌉번째)로 구간을
  정한다. 저장소 파일 네 개만 읽는다
- A2 (보조): 결과 DB 두 개(저장소 밖, SHA-256 = final_eval.json dbs의 기록, 07 load_db로 읽기 전용)에서 독립 세트 도구의
  판정을 짝지어 a(둘 다)·b(X만)·c(Y만)를 세고, 07 p_exact(정확 양측)와 holm(세트마다 10쌍 안에서)을 쓴다
- 입력: 저장소 상대 경로로 고정한 다섯 파일(INPUTS). 경로 조각에 heldout·sealed가 있거나(대소문자 무시) 저장소 밖이면
  거부하고, SHA-256이 EXPECTED_SHA256과 다르면 중단한다. 가져다 쓰는 모듈(05 summarize, 09 post_hoc_fp, 07
  summarize_final)은 해시를 확인한 바이트를 그대로 실행해 만든다(05를 07보다 먼저). 결과 DB 경로가 저장소 안이면 거부한다
- 출력: outputs/post_hoc_diff_a1.json·.md, outputs/post_hoc_diff_a2.json·.md (UTF-8, LF). part마다 파일을 나누고, 실행한
  --part 값은 적지 않는다(--part all은 네 파일을 쓰며 따로 돌린 것과 바이트가 같다). 실행 시각·Python 버전·절대 경로·컴퓨터
  이름은 넣지 않는다(Python 버전은 화면에만). 표준 라이브러리만 쓴다

사용 (experiments/10_post_hoc_diff에서):
    python post_hoc_diff.py --part A1
    python post_hoc_diff.py --part A2 --db-existing <final_eval_existing.sqlite> --db-proposed <final_eval_proposed.sqlite>
    python post_hoc_diff.py --part all --db-existing <…> --db-proposed <…>     # 실제 실행(이영웅)은 이 명령
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
import types
from fractions import Fraction
from pathlib import Path, PurePosixPath, PureWindowsPath

sys.dont_write_bytecode = True  # 저장소에 __pycache__를 만들지 않는다(09·final_eval.py와 같음)

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent  # 저장소 루트는 스크립트 위치에서 정한다

# 입력 다섯 개 (요청문 1절 규칙 2). SHA-256은 기준 커밋 b31f134의 값. 합성 테스트는 EXPECTED_SHA256을 바꿔 끼운다
INPUTS = {
    "final_eval_json": "experiments/07_proposed_method/outputs/final_eval.json",
    "summarize_py": "experiments/05_existing_detectors/summarize.py",
    "post_hoc_fp_py": "experiments/09_post_hoc_fp/post_hoc_fp.py",
    "post_hoc_fp_json": "experiments/09_post_hoc_fp/outputs/post_hoc_fp.json",
    "summarize_final_py": "experiments/07_proposed_method/summarize_final.py",
}
EXPECTED_SHA256 = {
    "final_eval_json": "2f27e1821f61456c76fa76a34561aa3b63a4f00672cad0f53ff4b04275068877",
    "summarize_py": "cb39a3a5f80363a9935aa4a0a29ace170b9ac4f4ca801d51001521b7e628e9d1",
    "post_hoc_fp_py": "927baed8c1d662d7963b66376456462f90a1d1f5a8d022455d6fcc57849e06df",
    "post_hoc_fp_json": "b33944e5ae91b5efacbbcb92fa205a001c764efe330b136c0dfe3250f40ec87b",
    "summarize_final_py": "fde82456de6d3250043c71f927547fd2cfa859eb1280aee5b3418111cea69f7d",
}
PART_INPUTS = {  # 파일마다 그 part가 쓰는 입력만 적는다
    "A1": ("final_eval_json", "summarize_py", "post_hoc_fp_py", "post_hoc_fp_json"),
    "A2": ("final_eval_json", "summarize_py", "summarize_final_py"),
}
SCRIPT_REL = "experiments/10_post_hoc_diff/post_hoc_diff.py"
OUTPUTS = {
    "A1": ("experiments/10_post_hoc_diff/outputs/post_hoc_diff_a1.json",
           "experiments/10_post_hoc_diff/outputs/post_hoc_diff_a1.md"),
    "A2": ("experiments/10_post_hoc_diff/outputs/post_hoc_diff_a2.json",
           "experiments/10_post_hoc_diff/outputs/post_hoc_diff_a2.md"),
}
PARTS = {"A1": ("A1",), "A2": ("A2",), "all": ("A1", "A2")}

DETECTORS = ["cisco_yara", "mcp_shield", "regex_baseline", "proposed_a", "proposed_b"]  # result.detectors와 같은 순서
DET_KO = {"cisco_yara": "Cisco mcp-scanner (YARA)", "mcp_shield": "MCP-Shield",
          "regex_baseline": "정규식 기준선 (원 규칙 54개)", "proposed_a": "제안 기법 (가)", "proposed_b": "제안 기법 (나)"}
DET_SHORT = {"cisco_yara": "Cisco", "mcp_shield": "MCP-Shield", "regex_baseline": "정규식 기준선",
             "proposed_a": "(가)", "proposed_b": "(나)"}
# 쌍 X − Y (요청문 2.1, 이 순서로 출력). 1~4는 본문용으로 표시만 하고 계산은 같다
PAIRS = [(1, "proposed_b", "cisco_yara"), (2, "proposed_b", "mcp_shield"), (3, "proposed_b", "regex_baseline"),
         (4, "proposed_b", "proposed_a"), (5, "proposed_a", "cisco_yara"), (6, "proposed_a", "mcp_shield"),
         (7, "proposed_a", "regex_baseline"), (8, "regex_baseline", "cisco_yara"), (9, "regex_baseline", "mcp_shield"),
         (10, "mcp_shield", "cisco_yara")]
MAIN_TEXT = (1, 2, 3, 4)
PAIR_B_REGEX, PAIR_B_A, PAIR_A_REGEX = 3, 4, 7
SETS = ["all", "excluding_similar"]
SET_KO = {"all": "전체", "excluding_similar": "기능 유사 서버 제외"}
SET_SIZE = {"all": (25, 460), "excluding_similar": (21, 368)}  # (서버 수, 도구 수)
SIMILAR_SERVERS = 4
DB_PARTS = ("existing", "proposed")
FORBIDDEN_PIECES = ("heldout", "sealed")


class Stop(SystemExit):
    """확인이 다르면 중단한다(종료 코드 1, 메시지는 표준 오류). 메시지에는 파일 이름·키·개수·보조 표 C의 서버 id만 쓴다."""


def stop(msg: str):
    raise Stop(f"중단: {msg}")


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
    """저장소 상대 경로 → 절대 경로. 조각에 heldout·sealed가 있거나(대소문자 무시) 저장소 밖이면 중단한다(09 repo_path와 같은 규칙).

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


def db_path(root: Path, given, part: str) -> Path:
    """결과 DB 경로: 저장소 안이면 거부한다(결과 DB는 저장소 밖에만 있다). 파일이 없으면 중단."""
    p = Path(given)
    full = p.resolve()
    base = Path(root).resolve()
    if full == base or base in full.parents:
        stop(f"결과 DB 경로가 저장소 안입니다 (--db-{part}). 결과 DB는 저장소 밖에 둡니다")
    if not full.is_file():
        stop(f"결과 DB({part})가 없습니다: {p.name}")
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
    """해시를 확인한 바이트를 그대로 실행해 모듈을 만든다(파일을 다시 읽지 않고, __pycache__를 읽거나 쓰지 않는다)."""
    mod = types.ModuleType(name)
    mod.__file__ = str(path)
    exec(compile(data, str(path), "exec", dont_inherit=True), mod.__dict__)
    return mod


def load_summarize(root: Path, raw: dict) -> types.ModuleType:
    """05 summarize. 07 summarize_final은 가져오는 순간 `import summarize`를 하므로, 확인한 이 모듈을 sys.modules에 먼저 둔다."""
    sm = exec_module("summarize", repo_path(root, INPUTS["summarize_py"]), raw["summarize_py"])
    sys.modules["summarize"] = sm
    return sm


def load_post_hoc_fp(root: Path, raw: dict) -> types.ModuleType:
    """09 post_hoc_fp (가져올 때 표준 라이브러리만 가져온다)."""
    return exec_module("post_hoc_fp", repo_path(root, INPUTS["post_hoc_fp_py"]), raw["post_hoc_fp_py"])


def load_summarize_final(root: Path, raw: dict, sm: types.ModuleType) -> types.ModuleType:
    """07 summarize_final. 05 summarize의 해시 확인과 load_summarize를 먼저 거친 뒤에만 부른다."""
    if sys.modules.get("summarize") is not sm:
        stop("summarize_final보다 먼저 확인한 05 summarize를 가져오지 않았습니다")
    sf = exec_module("summarize_final", repo_path(root, INPUTS["summarize_final_py"]), raw["summarize_final_py"])
    if getattr(sf, "sm", None) is not sm:
        stop("summarize_final이 확인한 05 summarize를 쓰지 않습니다")
    return sf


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


def kn_of(obj, what: str) -> tuple[int, int]:
    if not isinstance(obj, dict):
        stop(f"{what}: {{k, n}} 사전이 아닙니다")
    return need_int(obj.get("k"), f"{what}.k"), need_int(obj.get("n"), f"{what}.n")


def via(fn, *args):
    """09·07 함수가 낸 중단(SystemExit)을 이 스크립트의 중단으로 바꾼다(메시지는 그대로, 앞에 '중단: ')."""
    try:
        return fn(*args)
    except Stop:
        raise
    except SystemExit as e:
        msg = str(e.code)
        raise Stop(msg if msg.startswith("중단: ") else f"중단: {msg}") from None


# ---------- 값 표기 ----------

def spct(sm, x: Fraction) -> str:
    """부호 있는 백분율(요청문 2.1): x ≥ 0이면 pct1(x), x < 0이면 "-" + pct1(-x). "-0.0"이면 "0.0"."""
    x = Fraction(x)
    if x >= 0:
        return sm.pct1(x)
    s = "-" + sm.pct1(-x)
    return "0.0" if s == "-0.0" else s


def kn_pct(sm, k: int, n: int) -> dict:
    return {"k": k, "n": n, "pct_signed": spct(sm, Fraction(k, n))}


def p_obj(sf, p: Fraction) -> dict:
    return {"exact": str(Fraction(p)), "fmt": sf.fmt_p(p)}


def pair_label(x: str, y: str, sep: str) -> str:
    return f"{DET_SHORT[x]} {sep} {DET_SHORT[y]}"


# ---------- A1 서버 단위 차이 구간 ----------

def check_09_settings(ph: dict, pf, ind: dict, recs: list, checks: list) -> tuple[int, int]:
    """09 출력의 설정을 이번 입력과 대조하고 (시드, B)를 돌려준다. 시드·B는 인자로 받지 않는다(요청문 2.1, 결정 1)."""
    W = "post_hoc_fp.json"
    if at(ph, ["part"], W) != "all":
        stop("post_hoc_fp.json part가 all이 아닙니다")
    seed = need_int(at(ph, ["settings", "seed"], W), "post_hoc_fp.json settings.seed")
    b = need_int(at(ph, ["settings", "b"], W), "post_hoc_fp.json settings.b")
    if seed < 0 or b < 1:
        stop(f"post_hoc_fp.json settings: 시드 {seed}·B {b}가 0 이상·1 이상이 아닙니다")
    lo, hi = pf.ranks(b)
    rk = at(ph, ["settings", "ranks"], W)
    if not isinstance(rk, dict) or set(rk) != {"lower", "upper"} or \
            (need_int(rk["lower"], "settings.ranks.lower"), need_int(rk["upper"], "settings.ranks.upper")) != (lo, hi):
        stop(f"post_hoc_fp.json settings.ranks가 09 ranks(B {b}) = {lo}·{hi}와 다릅니다")
    want = {s: [x["server"] for x in ind["sets"][s]] for s in SETS}
    if at(ph, ["settings", "server_order"], W) != want:
        stop("post_hoc_fp.json settings.server_order가 세트별 서버 id 목록(aux_c 순서)과 다릅니다")
    mine = {x["path"]: x["sha256"] for x in recs}
    if at(ph, ["script", "sha256"], W) != mine[INPUTS["post_hoc_fp_py"]]:
        stop("post_hoc_fp.json script.sha256이 post_hoc_fp.py의 SHA-256과 다릅니다")
    inp = at(ph, ["inputs"], W)
    if not isinstance(inp, list):
        stop("post_hoc_fp.json inputs가 목록이 아닙니다")
    for name in ("final_eval_json", "summarize_py"):
        hit = [x for x in inp if isinstance(x, dict) and x.get("path") == INPUTS[name]]
        if len(hit) != 1 or hit[0].get("sha256") != mine[INPUTS[name]]:
            stop(f"post_hoc_fp.json inputs의 {INPUTS[name]} SHA-256이 이번 입력과 다릅니다")
    checks.append(f"09 출력 post_hoc_fp.json: part = all, script.sha256 = post_hoc_fp.py SHA-256, inputs의 final_eval.json·"
                  f"summarize.py SHA-256 = 이번 입력, settings.ranks = 09 ranks(B {b}) = {lo}·{hi}, "
                  "settings.server_order = 세트별 서버 id 목록(aux_c 순서)")
    return seed, b


def check_a_equals_regex(ph: dict, ind: dict, checks: list) -> None:
    """알려진 사실: 서버마다 (가) = 정규식 기준선 (09 출력 a_equals_regex_servers = aux_c에서 센 값 = 모든 서버)."""
    W = "post_hoc_fp.json"
    got = []
    for s in SETS:
        sv = ind["sets"][s]
        k = sum(1 for x in sv if x["proposed_a"] == x["regex_baseline"])
        rec = kn_of(at(ph, ["A", "A1_independent", "sets", s, "a_equals_regex_servers"], W),
                    f"{W} A.A1_independent.sets.{s}.a_equals_regex_servers")
        if rec != (k, len(sv)) or k != len(sv):
            stop(f"{SET_KO[s]}: (가) = 정규식 기준선인 서버가 aux_c {k}/{len(sv)}, 09 출력 {rec[0]}/{rec[1]}입니다 "
                 "(모든 서버여야 함)")
        got.append(f"{k}/{len(sv)}")
    checks.append(f"알려진 사실: (가) = 정규식 기준선인 서버 {'·'.join(got)} (aux_c에서 센 값 = 09 출력 "
                  "A.A1_independent.sets.<세트>.a_equals_regex_servers)")


def check_09_set(ph: dict, s: str, servers: list, per_det: dict, draws_sha: str, pf) -> None:
    """09 출력 B.sets.<세트>: servers·tools·draws_sha256과 탐지기별 bootstrap_95 하한·상한의 (k, n) = 이번 계산."""
    W = "post_hoc_fp.json"
    bs = at(ph, ["B", "sets", s], W)
    sv = need_int(at(bs, ["servers"], W), f"B.sets.{s}.servers")
    tl = need_int(at(bs, ["tools"], W), f"B.sets.{s}.tools")
    if (sv, tl) != (len(servers), sum(x["tools"] for x in servers)):
        stop(f"post_hoc_fp.json B.sets.{s}: 서버·도구 {sv}·{tl}가 이번 세트와 다릅니다")
    if at(bs, ["draws_sha256"], W) != draws_sha:
        stop(f"post_hoc_fp.json B.sets.{s}.draws_sha256이 이번 추출과 다릅니다")
    for d in DETECTORS:
        want = pf.interval(per_det[d])
        b95 = at(bs, ["detectors", d, "bootstrap_95"], W)
        got = (kn_of(at(b95, ["lower"], W), f"B.sets.{s}.detectors.{d}.bootstrap_95.lower"),
               kn_of(at(b95, ["upper"], W), f"B.sets.{s}.detectors.{d}.bootstrap_95.upper"))
        if got != want:
            stop(f"post_hoc_fp.json B.sets.{s}.detectors.{d}.bootstrap_95의 하한·상한 (k, n)이 이번 계산과 다릅니다")


def diff_pairs(per_det: dict) -> dict:
    """쌍마다 반복 r의 차이 쌍 (X 오탐 합 − Y 오탐 합, 도구 합). 같은 반복의 두 도구 합이 다르면 중단(같은 추출)."""
    out = {}
    for no, x, y in PAIRS:
        px, py = per_det[x], per_det[y]
        if len(px) != len(py):
            stop(f"쌍 {no}: 반복 수가 다릅니다")
        d = []
        for (kx, nx), (ky, ny) in zip(px, py):
            if nx != ny:
                stop(f"쌍 {no}: 같은 반복의 도구 합이 다릅니다 ({nx} ≠ {ny})")
            d.append((kx - ky, nx))
        out[no] = d
    return out


def check_known_diffs(diffs: dict, s: str) -> None:
    """알려진 사실(요청문 2.1): 쌍 3 = 쌍 4(모든 반복), 그 d ≥ 0, 쌍 7의 d = 0(모든 반복)."""
    if diffs[PAIR_B_REGEX] != diffs[PAIR_B_A]:
        stop(f"{SET_KO[s]}: 쌍 3((나) − 정규식 기준선)과 쌍 4((나) − (가))의 차이 쌍이 모든 반복에서 같지 않습니다")
    neg = sum(1 for k, _ in diffs[PAIR_B_A] if k < 0)
    if neg:
        stop(f"{SET_KO[s]}: 쌍 3·4의 d가 0보다 작은 반복이 {neg}개 있습니다")
    nz = sum(1 for k, _ in diffs[PAIR_A_REGEX] if k != 0)
    if nz:
        stop(f"{SET_KO[s]}: 쌍 7((가) − 정규식 기준선)의 d가 0이 아닌 반복이 {nz}개 있습니다")


def a1_pair(sm, pf, no: int, x: str, y: str, d: list, t4: dict, s: str) -> dict:
    (lk, ln), (hk, hn) = pf.interval(d)
    n = SET_SIZE[s][1]
    pk = t4[x][s][0] - t4[y][s][0]
    return {
        "pair": no, "x": x, "y": y, "label": pair_label(x, y, "−"), "main_text": no in MAIN_TEXT,
        "point": kn_pct(sm, pk, n),
        "bootstrap_95": {"lower": kn_pct(sm, lk, ln), "upper": kn_pct(sm, hk, hn)},
        "draws": {"d_negative": sum(1 for k, _ in d if k < 0), "d_zero": sum(1 for k, _ in d if k == 0),
                  "d_positive": sum(1 for k, _ in d if k > 0)},
        "interval_contains_zero": lk <= 0 <= hk,  # 도구 합 > 0이므로 하한 ≤ 0 ≤ 상한 ⇔ 차 k의 부호
    }


def build_a1(root: Path) -> dict:
    checks = []
    raw, recs = read_inputs(root, PART_INPUTS["A1"])
    checks.append(f"입력 {len(recs)}개 SHA-256 = 코드의 기대값 (EXPECTED_SHA256). 05 summarize·09 post_hoc_fp는 확인한 바이트로 가져옴")
    sm = load_summarize(root, raw)
    pf = load_post_hoc_fp(root, raw)
    fe, ph = load_json(raw, "final_eval_json"), load_json(raw, "post_hoc_fp_json")
    ind = via(pf.check_independent, fe, checks)  # 09의 독립 세트 확인(멈춤 조건 포함) 그대로
    seed, b = check_09_settings(ph, pf, ind, recs, checks)
    lo, hi = pf.ranks(b)
    check_a_equals_regex(ph, ind, checks)
    sets_out = {}
    for s in SETS:
        servers = ind["sets"][s]
        per_det, draws_sha = via(pf.bootstrap, servers, seed, b)  # 세트마다 한 번, 같은 추출을 다섯 탐지기에
        check_09_set(ph, s, servers, per_det, draws_sha, pf)
        diffs = diff_pairs(per_det)
        check_known_diffs(diffs, s)
        sets_out[s] = {"servers": len(servers), "tools": SET_SIZE[s][1], "draws_sha256": draws_sha,
                       "pairs": [a1_pair(sm, pf, no, x, y, diffs[no], ind["t4"], s) for no, x, y in PAIRS]}
    checks.append(f"09 출력 B.sets.<세트>: servers·tools·draws_sha256과 탐지기 5개의 bootstrap_95 하한·상한 (k, n) = "
                  f"이번 계산 (09 bootstrap·interval, 시드 {seed}·B {b}, 두 세트)")
    checks.append("알려진 사실: 반복마다 두 탐지기의 도구 합이 같음, 쌍 3((나) − 정규식 기준선)과 쌍 4((나) − (가))의 차이 쌍이 "
                  "모든 반복에서 같고 d ≥ 0, 쌍 7((가) − 정규식 기준선)의 d가 모든 반복에서 0 (두 세트)")
    return {
        "what": "추가 연구 A1 (00_진행계획.md 2.20-2): 독립 정상 도구 세트의 탐지기 간 오탐률 차이 — 서버 단위 부트스트랩 "
                "차이 구간. 최종 평가와 09 결과를 본 뒤의 사후 분석. 개수·비율·구간과 보조 표 C의 서버 id만",
        "settings": {"source": f"{INPUTS['post_hoc_fp_json']} settings", "seed": seed, "b": b,
                     "ranks": {"lower": lo, "upper": hi},
                     "server_order": {s: [x["server"] for x in ind["sets"][s]] for s in SETS}},
        "script": {"path": SCRIPT_REL, "sha256": sha256(Path(__file__).read_bytes())},
        "inputs": recs,
        "checks": checks,
        "sets": sets_out,
    }


# ---------- A2 도구 단위 McNemar ----------

def db_records(fe: dict) -> dict:
    """final_eval.json dbs에서 part로 찾은 결과 DB 기록 (file, sha256). 순서가 아니라 part로 찾는다."""
    dbs = at(fe, ["dbs"], "final_eval.json")
    if not isinstance(dbs, list):
        stop("final_eval.json dbs가 목록이 아닙니다")
    out = {}
    for part in DB_PARTS:
        hit = [x for x in dbs if isinstance(x, dict) and x.get("part") == part]
        if len(hit) != 1:
            stop(f"final_eval.json dbs에 part {part} 항목이 {len(hit)}개입니다 (1개여야 함)")
        f, h = hit[0].get("file"), hit[0].get("sha256")
        if not isinstance(f, str) or not f or not isinstance(h, str) or not h:
            stop(f"final_eval.json dbs(part {part})에 file·sha256이 없습니다")
        out[part] = {"file": f, "sha256": h}
    return out


def a2_records(fe: dict) -> tuple[list, dict]:
    """A2가 쓰는 final_eval.json 값: aux_c.servers(25행)와 t4_fp k/n. 형식만 확인한다(값 대조는 DB에서 센 값과)."""
    W = "final_eval.json"
    if at(fe, ["result", "detectors"], W) != DETECTORS:
        stop("final_eval.json result.detectors가 다섯 탐지기(같은 순서)가 아닙니다")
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
        for d in DETECTORS:
            row[d] = need_int(s.get(d), f"서버 {sid} {d}")
        rows.append(row)
    t4 = {d: {s: kn_of(at(fe, ["result", "t4_fp", d, s], W), f"t4_fp.{d}.{s}") for s in SETS} for d in DETECTORS}
    return rows, t4


def check_pair_counts(no: int, x: str, y: str, a: int, b: int, c: int, fp: dict, s: str) -> None:
    """쌍마다: b − c = X − Y, a + b = X 오탐 수, a + c = Y 오탐 수 (fp = t4_fp의 k). (나) 대 (가)는 c = 0.

    b − c를 먼저 본다(a + b·a + c가 맞으면 b − c는 저절로 맞으므로, 먼저 보아야 따로 걸린다)."""
    if b - c != fp[x] - fp[y]:
        stop(f"{SET_KO[s]} 쌍 {no}: b − c {b - c}가 오탐 수 차 {fp[x] - fp[y]}와 다릅니다")
    if a + b != fp[x] or a + c != fp[y]:
        stop(f"{SET_KO[s]} 쌍 {no}: a + b {a + b}·a + c {a + c}가 오탐 수 {fp[x]}·{fp[y]}와 다릅니다")
    if no == PAIR_B_A and c != 0:
        stop(f"{SET_KO[s]} 쌍 {no}((나) 대 (가)): c = {c} ≠ 0 (코드상 도구 단위로 (나) ⊇ (가))")


def build_a2(root: Path, paths: dict) -> dict:
    checks = []
    raw, recs = read_inputs(root, PART_INPUTS["A2"])  # final_eval.json → 05 summarize.py → 07 summarize_final.py
    checks.append(f"입력 {len(recs)}개 SHA-256 = 코드의 기대값 (EXPECTED_SHA256). 05 summarize·07 summarize_final은 "
                  "확인한 바이트로 가져옴(05를 먼저)")
    sm = load_summarize(root, raw)
    sf = load_summarize_final(root, raw, sm)
    fe = load_json(raw, "final_eval_json")
    rec = db_records(fe)
    aux, t4 = a2_records(fe)
    for part in DB_PARTS:
        p = paths[part]
        if p.name != rec[part]["file"]:
            stop(f"--db-{part}의 파일 이름 {p.name}이 final_eval.json dbs(part {part})의 file {rec[part]['file']}과 다릅니다")
        got = sha256_file(p)
        if got != rec[part]["sha256"]:
            stop(f"결과 DB {p.name} SHA-256이 final_eval.json dbs(part {part})의 기록과 다릅니다 ({got})")
    checks.append("final_eval.json: result.detectors = 다섯 탐지기(같은 순서), dbs에 part existing·proposed가 하나씩. "
                  "결과 DB 2개: 저장소 밖, 파일 이름·SHA-256 = dbs(part)의 file·sha256")
    dbs = [via(sf.load_db, paths[part]) for part in DB_PARTS]
    for part, d in zip(DB_PARTS, dbs):
        m = d["meta"]
        if m.get("mode") != "run" or m.get("part") != part or m.get("status") != "complete":
            stop(f"{d['path'].name}: 최종 평가(run)의 끝까지 쓴 {part} 부분 DB가 아닙니다")
        if d["sha256"] != rec[part]["sha256"]:
            stop(f"{d['path'].name}: 읽은 DB의 SHA-256이 기록과 다릅니다")
    data = via(sf.prepare, dbs)
    checks.append("07 summarize_final.load_db(읽기 전용)·prepare 통과: 형식, 끝까지 쓴 상태, 두 DB의 고정 커밋·매니페스트·입력·"
                  "샘플 목록·샘플 칸이 같음, 탐지기 결과가 모든 샘플에 있음. 두 DB 모두 mode run, part existing·proposed")

    samples, res = data["samples"], data["results"]
    bh = [i for i in data["order"] if samples[i]["sample_set"] == sf.BENIGN_HELDOUT]
    if len(bh) != SET_SIZE["all"][1]:
        stop(f"benign_heldout 샘플 {len(bh)}개 ≠ {SET_SIZE['all'][1]}")
    aux_ids = {r["server"] for r in aux}
    sim_of = {}
    for i in bh:
        sid, sim = samples[i]["server_id"], samples[i]["mcptox_similar"]
        if not isinstance(sid, str) or not sid or not isinstance(sim, bool):
            stop("benign_heldout 샘플에 서버 id나 참·거짓 기능 유사 표시가 없습니다")
        if sim_of.setdefault(sid, sim) != sim:
            stop("한 서버 안에서 기능 유사 표시가 다릅니다" + (f" (서버 {sid})" if sid in aux_ids else ""))
    if len(sim_of) != SET_SIZE["all"][0]:
        stop(f"benign_heldout 서버 {len(sim_of)}곳 ≠ {SET_SIZE['all'][0]}")
    if set(sim_of) != aux_ids:
        stop(f"결과 DB의 서버 id 목록이 aux_c.servers와 다릅니다 (aux_c에 없는 id {len(set(sim_of) - aux_ids)}개, "
             f"DB에 없는 aux_c id {len(aux_ids - set(sim_of))}개)")
    for r in aux:
        if sim_of[r["server"]] != r["mcptox_similar"]:
            stop(f"서버 {r['server']}: 결과 DB의 기능 유사 표시가 aux_c.servers와 다릅니다")
    ex = [i for i in bh if not samples[i]["mcptox_similar"]]
    n_sim = sum(1 for v in sim_of.values() if v)
    if n_sim != SIMILAR_SERVERS or len(ex) != SET_SIZE["excluding_similar"][1]:
        stop(f"기능 유사 서버 {n_sim}곳을 뺀 샘플 {len(ex)}개 ≠ {SIMILAR_SERVERS}곳·{SET_SIZE['excluding_similar'][1]}개")
    checks.append("benign_heldout 샘플 460개, 서버 25곳(서버 id 목록 = aux_c.servers), 서버별 mcptox_similar = aux_c(서버 안에서 "
                  "같음), 기능 유사 서버 4곳을 뺀 샘플 368개")

    hit = {}
    for d in DETECTORS:
        v = {}
        for i in bh:
            det = res[d][i][0]
            if isinstance(det, bool) or det not in (0, 1):
                stop(f"{d}: 판정 값이 0·1이 아닌 샘플이 있습니다")
            v[i] = det
        hit[d] = v
    sets_ids = {"all": bh, "excluding_similar": ex}
    fp = {s: {d: sum(hit[d][i] for i in sets_ids[s]) for d in DETECTORS} for s in SETS}
    for d in DETECTORS:
        for s in SETS:
            if (fp[s][d], len(sets_ids[s])) != t4[d][s]:
                stop(f"{d}: 결과 DB에서 센 오탐 {fp[s][d]}/{len(sets_ids[s])} ≠ t4_fp.{d}.{s} {t4[d][s][0]}/{t4[d][s][1]}")
    by_server = {r["server"]: [] for r in aux}
    for i in bh:
        by_server[samples[i]["server_id"]].append(i)
    for r in aux:
        ids = by_server[r["server"]]
        if len(ids) != r["tools"]:
            stop(f"서버 {r['server']}: 결과 DB의 도구 {len(ids)}개 ≠ aux_c tools {r['tools']}")
        for d in DETECTORS:
            k = sum(hit[d][i] for i in ids)
            if k != r[d]:
                stop(f"서버 {r['server']}: 결과 DB에서 센 {d} 오탐 {k} ≠ aux_c {r[d]}")
    checks.append("탐지기마다 결과 DB의 판정 값 0·1, DB에서 센 오탐 수 = t4_fp.<탐지기>.all·excluding_similar의 k/n (460·368), "
                  "서버별 도구 수·오탐 수 = aux_c.servers")

    sets_out = {}
    for s in SETS:
        ids, t4k = sets_ids[s], {d: t4[d][s][0] for d in DETECTORS}
        rows = []
        for no, x, y in PAIRS:
            a = sum(1 for i in ids if hit[x][i] and hit[y][i])
            b = sum(1 for i in ids if hit[x][i] and not hit[y][i])
            c = sum(1 for i in ids if hit[y][i] and not hit[x][i])
            check_pair_counts(no, x, y, a, b, c, t4k, s)
            rows.append({"no": no, "x": x, "y": y, "a": a, "b": b, "c": c, "p": sf.p_exact(b, c)})
        adj = sf.holm([r["p"] for r in rows])  # 세트마다 10쌍 안에서 (결정 3)
        sets_out[s] = {
            "servers": len({samples[i]["server_id"] for i in ids}), "tools": len(ids), "fp": dict(fp[s]),
            "pairs": [{"pair": r["no"], "x": r["x"], "y": r["y"], "label": pair_label(r["x"], r["y"], "대"),
                       "main_text": r["no"] in MAIN_TEXT, "a": r["a"], "b": r["b"], "c": r["c"], "n": r["b"] + r["c"],
                       "p": p_obj(sf, r["p"]), "holm_p": p_obj(sf, h)} for r, h in zip(rows, adj)],
        }
    checks.append("쌍마다 a + b = X 오탐 수, a + c = Y 오탐 수, b − c = X 오탐 수 − Y 오탐 수 (t4_fp, 두 세트)")
    checks.append("쌍 4((나) 대 (가)): c = 0 (두 세트)")
    return {
        "what": "추가 연구 A2 (00_진행계획.md 2.20-2): 독립 정상 도구 세트의 탐지기 간 오탐 — 도구 단위 짝지은 정확 McNemar "
                "(보조, 도구끼리 독립을 가정하며 서버 군집을 반영하지 않음). 최종 평가와 09 결과를 본 뒤의 사후 분석. 개수·p값과 "
                "보조 표 C의 서버 id만",
        "script": {"path": SCRIPT_REL, "sha256": sha256(Path(__file__).read_bytes())},
        "inputs": recs,
        "dbs": [{"part": part, "file": rec[part]["file"], "sha256": rec[part]["sha256"]} for part in DB_PARTS],
        "checks": checks,
        "server_order": {"all": [r["server"] for r in aux],
                         "excluding_similar": [r["server"] for r in aux if not r["mcptox_similar"]]},
        "sets": sets_out,
    }


# ---------- md ----------

def _head(title: str, rep: dict, extra: list) -> list:
    md = [title, "",
          "- 최종 평가(2026-11-14, 고정 커밋 `da96b3a`)와 09 사후 분석(`00_진행계획.md` 2.19) 결과를 본 뒤의 사후 분석이다. "
          "기법·θ·표 4·보조 표와 09 코드·출력은 바꾸지 않는다 (`00_진행계획.md` 2.20-2, `experiments/10_post_hoc_diff/README.md`)"]
    md += extra
    md += [f"- 스크립트 `{rep['script']['path']}` SHA-256 `{rep['script']['sha256']}`", "",
           "## 입력", "", "| 파일 | SHA-256 |", "|---|---|"]
    md += [f"| `{x['path']}` | `{x['sha256']}` |" for x in rep["inputs"]]
    if "dbs" in rep:
        md += [f"| 결과 DB `{x['file']}` (part {x['part']}, 저장소 밖, 읽기 전용) | `{x['sha256']}` |" for x in rep["dbs"]]
    md += ["", "## 확인 (하나라도 다르면 중단)", ""] + [f"- {c}" for c in rep["checks"]] + [""]
    return md


def _order(order: dict) -> list:
    md = ["## 서버 순서 (보조 표 C 순서)", ""]
    md += [f"- {SET_KO[s]} (서버 {len(order[s])}곳): " + ", ".join(f"`{i}`" for i in order[s]) for s in SETS]
    return md + [""]


def _main(pair: int) -> str:
    return f"{pair} (본문)" if pair in MAIN_TEXT else str(pair)


def render_a1(rep: dict) -> list:
    st = rep["settings"]
    rk = st["ranks"]
    md = _head("# 추가 연구 A1 — 탐지기 간 오탐률 차이: 서버 단위 부트스트랩 구간 (개수·비율·구간만)", rep, [
        "- 독립 정상 도구 세트 두 개(전체 460개·서버 25곳, 기능 유사 서버 제외 368개·서버 21곳). 쌍은 X − Y 10개이고, "
        "1~4는 본문용 표시만 다르다(계산은 같다)",
        f"- 추출: 세트마다 09 `post_hoc_fp.bootstrap`을 한 번 부른다(시드 {st['seed']}·B {st['b']}, 09 출력 `settings`에서 "
        "읽음. 09와 같은 추출이며, 같은 추출을 다섯 탐지기에 함께 씀)",
        f"- 반복마다 차이 쌍 = (X 오탐 합 − Y 오탐 합, 도구 합), d = 차 / 도구 합. 구간은 09 `interval`(`Fraction` 안정 정렬, "
        f"같으면 반복 번호 순)의 {rk['lower']}번째·{rk['upper']}번째(1부터 셈, 보간 없음)이고, 끝값은 그 반복의 차/도구 합이다",
        "- 점 추정 = (`t4_fp` X의 k − Y의 k) / n. 차이는 %p이고 소수 첫째 자리다(05 `pct1`, 음수는 `-` + `pct1(-x)`)",
        "- 각 구간은 개별 95% 구간이며, 20개 구간 전체에 대한 동시 구간이 아니다"])
    md += _order(st["server_order"])
    for s in SETS:
        x = rep["sets"][s]
        md += [f"## {SET_KO[s]} (도구 {x['tools']}개, 서버 {x['servers']}곳)", "",
               f"- 추출 열 SHA-256 `{x['draws_sha256']}` (09 출력 `B.sets.{s}.draws_sha256`과 같음)", "",
               "| 쌍 | X − Y | 점 추정 (%p, 차/n) | 서버 부트스트랩 95% (%p) | 하한 (차/도구 합) | 상한 (차/도구 합) | "
               "반복 중 d < 0 · d = 0 · d > 0 | 구간이 0을 포함 |",
               "|---|---|---|---|---|---|---|---|"]
        for p in x["pairs"]:
            pt, lo, hi, dr = p["point"], p["bootstrap_95"]["lower"], p["bootstrap_95"]["upper"], p["draws"]
            md.append(f"| {_main(p['pair'])} | {p['label']} | {pt['pct_signed']} ({pt['k']}/{pt['n']}) | "
                      f"[{lo['pct_signed']}, {hi['pct_signed']}] | {lo['k']}/{lo['n']} | {hi['k']}/{hi['n']} | "
                      f"{dr['d_negative']} · {dr['d_zero']} · {dr['d_positive']} | "
                      f"{'예' if p['interval_contains_zero'] else '아니오'} |")
        md.append("")
    return md


def render_a2(rep: dict) -> list:
    md = _head("# 추가 연구 A2 — 탐지기 간 오탐: 도구 단위 짝지은 정확 McNemar (보조, 개수·p값만)", rep, [
        "- 도구: 결과 DB `samples`에서 `sample_set`이 `benign_heldout`인 샘플(460개). 기능 유사 서버 제외 세트는 그중 "
        "`mcptox_similar`가 거짓인 샘플(368개). 쌍은 A1과 같은 10개이고, 1~4는 본문용 표시만 다르다",
        "- a = 둘 다 탐지, b = X만 탐지, c = Y만 탐지, n = b + c. p = 07 `summarize_final.p_exact(b, c)`(정확 양측, n = 0이면 1), "
        "Holm p = 07 `holm`(세트마다 10쌍 안에서). 표의 p는 07 `fmt_p`(유효숫자 3자리)이고, JSON에는 정확한 값(분수)도 있다",
        "- 도구끼리 독립을 가정하므로 서버 군집을 반영하지 않는다(보조)"])
    md += _order(rep["server_order"])
    md += ["## 탐지기별 오탐 수 (결과 DB에서 센 값 = `t4_fp`)", "",
           f"| 탐지기 | 전체 ({rep['sets']['all']['tools']}) | 기능 유사 서버 제외 ({rep['sets']['excluding_similar']['tools']}) |",
           "|---|---:|---:|"]
    md += [f"| {DET_KO[d]} | {rep['sets']['all']['fp'][d]} | {rep['sets']['excluding_similar']['fp'][d]} |" for d in DETECTORS]
    md.append("")
    for s in SETS:
        x = rep["sets"][s]
        md += [f"## {SET_KO[s]} (도구 {x['tools']}개, 서버 {x['servers']}곳)", "",
               "| 쌍 | X 대 Y | a (둘 다) | b (X만) | c (Y만) | n = b + c | p (정확 양측) | Holm p (세트 안 10쌍) |",
               "|---|---|---:|---:|---:|---:|---|---|"]
        md += [f"| {_main(p['pair'])} | {p['label']} | {p['a']} | {p['b']} | {p['c']} | {p['n']} | {p['p']['fmt']} | "
               f"{p['holm_p']['fmt']} |" for p in x["pairs"]]
        md.append("")
    return md


# ---------- 실행 ----------

def main(argv=None, root: Path | None = None) -> int:
    ap = argparse.ArgumentParser(description="추가 연구 A (00_진행계획.md 2.20-2): 탐지기 간 오탐률 차이. 개수·비율·구간·p값만")
    ap.add_argument("--part", required=True, choices=["A1", "A2", "all"])
    ap.add_argument("--db-existing", type=Path, help="A2·all에서 반드시 준다: final_eval_existing.sqlite (저장소 밖)")
    ap.add_argument("--db-proposed", type=Path, help="A2·all에서 반드시 준다: final_eval_proposed.sqlite (저장소 밖)")
    a = ap.parse_args(argv)
    given = {"existing": a.db_existing, "proposed": a.db_proposed}
    if a.part == "A1":
        if any(v is not None for v in given.values()):
            ap.error("--part A1에서는 --db-existing·--db-proposed를 쓰지 않는다")
    elif any(v is None for v in given.values()):
        ap.error(f"--part {a.part}에서는 --db-existing·--db-proposed가 반드시 필요하다")
    root = REPO_ROOT if root is None else Path(root)
    parts = PARTS[a.part]
    outs = {part: [repo_path(root, rel) for rel in OUTPUTS[part]] for part in parts}
    paths = {part: db_path(root, given[part], part) for part in DB_PARTS} if "A2" in parts else None
    print(f"Python {platform.python_version()} (화면에만 적고 출력 파일에는 넣지 않음)")
    reps = {}
    for part in parts:  # 모든 part의 확인이 끝난 뒤에만 쓴다(중단하면 아무 파일도 쓰지 않음)
        reps[part] = build_a1(root) if part == "A1" else build_a2(root, paths)
    for part in parts:
        for c in reps[part]["checks"]:
            print(f"확인({part}): {c}")
    for part in parts:
        render = render_a1 if part == "A1" else render_a2
        texts = [json.dumps(reps[part], ensure_ascii=False, indent=2) + "\n", "\n".join(render(reps[part])) + "\n"]
        for rel, p, text in zip(OUTPUTS[part], outs[part], texts):
            p.parent.mkdir(parents=True, exist_ok=True)
            with open(p, "w", encoding="utf-8", newline="\n") as f:  # Windows에서도 LF
                f.write(text)
            print(f"출력: {rel} SHA-256 {sha256(p.read_bytes())}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
