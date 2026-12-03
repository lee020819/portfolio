"""최종 평가 뒤 사후 보조 분석: 오탐 나누기(분석 A)·서버 군집 구간(분석 B) (00_진행계획.md 2.19, 2026-11-24 결정).

최종 평가(2026-11-14, 고정 커밋 da96b3a)는 이미 끝났다. 이 스크립트는 저장소에 있는 결과 파일과 개발용 기록 여섯 개만
읽고, 기법·결과 파일·고정 파일과 표 4·보조 표의 수치는 바꾸지 않는다. 출력에는 개수·비율·구간과 보조 표 C에 이미 있는
서버 id만 쓴다(도구 이름·문장 없음). 정의·근거·실행 방법은 같은 폴더 README.md.

- 입력: 저장소 상대 경로로 고정한 여섯 파일(INPUTS). 경로 조각에 heldout·sealed가 있거나(대소문자 무시) 저장소 밖이면
  거부하고, SHA-256이 EXPECTED_SHA256과 다르면 중단한다. --part와 관계없이 여섯 파일을 모두 확인하고 모든 확인을 거친다
- 분석 A: A-1 독립 세트(460·368) 오탐 k/n·(나) − (가)·서버별 표 / A-2 MCPTox 정상 도구 353개(기존 탐지기, (가),
  (나)와 분류기 단독의 검증 폴드 점수, 겹침, 학습 표본 점수 참고 행) / A-3 탐지기 5개 × {353, 460, 368} 나란히 놓기
- 분석 B: 세트마다 random.Random(시드).randrange(서버 수)로 서버를 복원 추출(B회) → 오탐 합 / 도구 합 → Fraction
  안정 정렬 → ⌈0.025B⌉·⌈0.975B⌉번째(1부터 셈, 보간 없음). 서버 분포 요약을 함께 낸다
- 출력: outputs/post_hoc_fp.json·.md (UTF-8, LF). 실행 시각·Python 버전·절대 경로·컴퓨터 이름은 넣지 않는다
  (Python 버전은 화면에만). 표준 라이브러리만 쓰고, 05 summarize.py의 cell·pct1을 가져다 쓴다

사용 (experiments/09_post_hoc_fp에서):
    python post_hoc_fp.py --part all --seed <시드>          # B 기본값 10000. 실제 실행과 대조는 이 출력으로만
    python post_hoc_fp.py --part A
    python post_hoc_fp.py --part B --seed <시드> [--b <양의 정수>]
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import platform
import random
import sys
from fractions import Fraction
from pathlib import Path, PurePosixPath, PureWindowsPath

sys.dont_write_bytecode = True  # 05 폴더에 __pycache__를 만들지 않는다(final_eval.py와 같음)

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent  # 저장소 루트는 스크립트 위치에서 정한다

# 입력 여섯 개 (요청문 1절 규칙 2). SHA-256은 기준 커밋 91c3d1b의 값. 합성 테스트는 EXPECTED_SHA256을 바꿔 끼운다
INPUTS = {
    "final_eval_json": "experiments/07_proposed_method/outputs/final_eval.json",
    "final_eval_md": "experiments/07_proposed_method/outputs/final_eval.md",
    "cv_dev_json": "experiments/07_proposed_method/outputs/cv_dev.json",
    "rules_dev_json": "experiments/07_proposed_method/outputs/rules_dev.json",
    "detection_dev_json": "experiments/05_existing_detectors/outputs/detection_dev.json",
    "summarize_py": "experiments/05_existing_detectors/summarize.py",
}
EXPECTED_SHA256 = {
    "final_eval_json": "2f27e1821f61456c76fa76a34561aa3b63a4f00672cad0f53ff4b04275068877",
    "final_eval_md": "46b1ebd6802814d3c6de0f70c216d8f3515202d59acd0d16c0fcb0f2b2a835c0",
    "cv_dev_json": "75c385057dbaded741f276e529cc1b0e2259521118cc1da6ecdbefaf11363aab",
    "rules_dev_json": "2a4b927c974c8fe32c8f6706c2874b52434818602bad41e6954eb8fd92050e84",
    "detection_dev_json": "e8b94fc9edddc952ffb27355c5ec72c543bd0cccd6dd6920f082e58ce3d1e3fc",
    "summarize_py": "cb39a3a5f80363a9935aa4a0a29ace170b9ac4f4ca801d51001521b7e628e9d1",
}
SCRIPT_REL = "experiments/09_post_hoc_fp/post_hoc_fp.py"
OUT_JSON = "experiments/09_post_hoc_fp/outputs/post_hoc_fp.json"
OUT_MD = "experiments/09_post_hoc_fp/outputs/post_hoc_fp.md"

DETECTORS = ["cisco_yara", "mcp_shield", "regex_baseline", "proposed_a", "proposed_b"]  # result.detectors와 같은 순서
EXISTING = DETECTORS[:3]
DET_KO = {"cisco_yara": "Cisco mcp-scanner (YARA)", "mcp_shield": "MCP-Shield",
          "regex_baseline": "정규식 기준선 (원 규칙 54개)", "proposed_a": "제안 기법 (가)",
          "proposed_b": "제안 기법 (나)"}
SETS = ["all", "excluding_similar"]
SET_KO = {"all": "전체", "excluding_similar": "기능 유사 서버 제외"}
SET_SIZE = {"all": (25, 460), "excluding_similar": (21, 368)}  # (서버 수, 도구 수)
SIMILAR_SERVERS = 4
N_MCPTOX = 353
DEFAULT_B = 10000
FORBIDDEN_PIECES = ("heldout", "sealed")
T4_FP_HEADING = "**표 4. RQ3 비교 — 오탐률"  # final_eval.md 표 4 오탐률 제목 줄의 앞부분
DASH = "–"  # 값이 없는 칸 (summarize.cell의 n = 0 표기와 같은 글자)


class Stop(SystemExit):
    """확인이 다르면 중단한다(종료 코드 1, 메시지는 표준 오류). 메시지에는 파일·키·개수·서버 id만 쓴다."""


def stop(msg: str):
    raise Stop(f"중단: {msg}")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------- 경로와 입력 ----------

def _forbidden(piece: str) -> bool:
    low = piece.lower()
    return any(w in low for w in FORBIDDEN_PIECES)


def repo_path(root: Path, rel: str) -> Path:
    """저장소 상대 경로 → 절대 경로. 조각에 heldout·sealed가 있거나(대소문자 무시) 저장소 밖이면 중단한다.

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


def read_inputs(root: Path) -> tuple[dict, list]:
    """여섯 파일을 읽고 SHA-256을 기대값과 대조한다. 내용은 해시를 잰 바이트 그대로 쓴다."""
    raw, recs = {}, []
    for name, rel in INPUTS.items():
        p = repo_path(root, rel)
        try:
            data = p.read_bytes()
        except FileNotFoundError:
            stop(f"입력 파일이 없습니다: {rel}")
        got = sha256(data)
        if got != EXPECTED_SHA256[name]:
            stop(f"{rel} SHA-256이 기대값과 다릅니다 ({got})")
        raw[name] = data
        recs.append({"path": rel, "sha256": got})
    return raw, recs


def load_summarize(root: Path):
    """05 summarize.py를 final_eval.py 64·66행과 같게 가져온다(sys.path.insert 뒤 import). 해시를 확인한 뒤에만 부른다."""
    p = repo_path(root, INPUTS["summarize_py"])
    sys.modules.pop("summarize", None)  # 이미 올라온 다른 summarize를 쓰지 않는다(테스트에서 여러 번 부름)
    sys.path.insert(0, str(p.parent))
    importlib.invalidate_caches()
    import summarize  # noqa: E402
    if Path(summarize.__file__).resolve() != p:
        stop(f"summarize를 {INPUTS['summarize_py']}에서 가져오지 못했습니다")
    return summarize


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


def need_kn(obj, what: str) -> tuple[int, int]:
    if not isinstance(obj, dict):
        stop(f"{what}: {{k, n}} 사전이 아닙니다")
    k, n = need_int(obj.get("k"), f"{what}.k"), need_int(obj.get("n"), f"{what}.n")
    if n < 1 or not 0 <= k <= n:
        stop(f"{what}: 0 ≤ k ≤ n, n ≥ 1이 아닙니다 ({k}/{n})")
    return k, n


def kn_dict(kn: tuple[int, int]) -> dict:
    return {"k": kn[0], "n": kn[1]}


# ---------- 확인 (요청문 2.1 멈춤 조건) ----------

def check_independent(fe: dict, checks: list) -> dict:
    """A-1 확인. 돌려주는 값: 서버 행(aux_c 순서), 세트별 서버 목록(같은 순서), t4_fp의 k/n."""
    W = "final_eval.json"
    r = at(fe, ["result"], W)
    if at(r, ["mode"], W) != "run":
        stop("final_eval.json result.mode가 run이 아닙니다")
    if at(r, ["detectors"], W) != DETECTORS:
        stop("final_eval.json result.detectors가 다섯 탐지기(같은 순서)가 아닙니다")
    want = {"benign_heldout": SET_SIZE["all"][1], "benign_heldout_excluding_similar": SET_SIZE["excluding_similar"][1],
            "servers": SET_SIZE["all"][0], "benign_mcptox": N_MCPTOX}
    for key, w in want.items():
        got = need_int(at(r, ["counts", key], W), f"result.counts.{key}")
        if got != w:
            stop(f"result.counts.{key} {got} ≠ {w}")
    checks.append("result.mode = run, result.detectors = 다섯 탐지기(같은 순서), "
                  "result.counts benign_heldout·benign_heldout_excluding_similar·servers·benign_mcptox = 460·368·25·353")

    rows_in = at(r, ["aux_c", "servers"], W)
    if not isinstance(rows_in, list):
        stop("final_eval.json result.aux_c.servers가 목록이 아닙니다")
    servers, seen = [], set()
    for i, s in enumerate(rows_in):
        if not isinstance(s, dict) or not isinstance(s.get("server"), str) or not s["server"]:
            stop(f"result.aux_c.servers[{i}]: 서버 id가 없습니다")
        sid = s["server"]
        if sid in seen:
            stop(f"서버 id가 겹칩니다: {sid}")
        seen.add(sid)
        if not isinstance(s.get("mcptox_similar"), bool):
            stop(f"서버 {sid}: mcptox_similar가 참·거짓 값이 아닙니다")
        tools = need_int(s.get("tools"), f"서버 {sid} tools")
        if tools < 1:
            stop(f"서버 {sid}: 도구 수 {tools} < 1")
        row = {"server": sid, "mcptox_similar": s["mcptox_similar"], "tools": tools}
        for d in DETECTORS:
            v = need_int(s.get(d), f"서버 {sid} {d}")
            if not 0 <= v <= tools:
                stop(f"서버 {sid}: {d} {v}가 0 미만이거나 도구 수 {tools}보다 큽니다")
            row[d] = v
        if row["proposed_b"] < row["proposed_a"]:
            stop(f"서버 {sid}: (나) {row['proposed_b']} < (가) {row['proposed_a']}")
        servers.append(row)
    checks.append("aux_c.servers: 서버 id 겹침 없음, mcptox_similar 참·거짓, 도구 수 ≥ 1, "
                  "탐지기 값 0 이상 도구 수 이하, 모든 서버에서 (나) ≥ (가)")

    sets = {"all": servers, "excluding_similar": [s for s in servers if not s["mcptox_similar"]]}
    for name in SETS:
        got = (len(sets[name]), sum(s["tools"] for s in sets[name]))
        if got != SET_SIZE[name]:
            stop(f"{SET_KO[name]}: 서버·도구 {got[0]}·{got[1]} ≠ {SET_SIZE[name][0]}·{SET_SIZE[name][1]}")
    total = at(r, ["aux_c", "total"], W)
    t_tools = need_int(at(total, ["tools"], W), "aux_c.total.tools")
    t_sim = need_int(at(total, ["similar_servers"], W), "aux_c.total.similar_servers")
    n_sim = len(servers) - len(sets["excluding_similar"])
    if (t_tools, t_sim, n_sim) != (SET_SIZE["all"][1], SIMILAR_SERVERS, SIMILAR_SERVERS):
        stop(f"aux_c.total tools·similar_servers {t_tools}·{t_sim}, 기능 유사 서버 {n_sim}곳 ≠ 460·4·4")
    checks.append("서버 25곳·도구 460개, 기능 유사 서버 제외 21곳·368개 (result.counts, aux_c.total tools 460·similar_servers 4와 같음)")

    t4 = {}
    for d in DETECTORS:
        k_all, n_all = need_kn(at(r, ["t4_fp", d, "all"], W), f"t4_fp.{d}.all")
        k_ex, n_ex = need_kn(at(r, ["t4_fp", d, "excluding_similar"], W), f"t4_fp.{d}.excluding_similar")
        swf = need_int(at(r, ["t4_fp", d, "servers_with_fp"], W), f"t4_fp.{d}.servers_with_fp")
        tot = need_int(at(total, [d], W), f"aux_c.total.{d}")
        if (n_all, n_ex) != (SET_SIZE["all"][1], SET_SIZE["excluding_similar"][1]):
            stop(f"t4_fp.{d}: n {n_all}·{n_ex} ≠ 460·368")
        s_all = sum(s[d] for s in sets["all"])
        s_ex = sum(s[d] for s in sets["excluding_similar"])
        nz = sum(1 for s in servers if s[d] > 0)
        if not s_all == tot == k_all:
            stop(f"{d}: 서버별 합 {s_all}, aux_c.total {tot}, t4_fp.all.k {k_all}이 같지 않습니다")
        if s_ex != k_ex:
            stop(f"{d}: 기능 유사가 아닌 서버의 합 {s_ex} ≠ t4_fp.excluding_similar.k {k_ex}")
        if nz != swf:
            stop(f"{d}: 오탐이 있는 서버 {nz}곳 ≠ t4_fp.servers_with_fp {swf}")
        t4[d] = {"all": (k_all, n_all), "excluding_similar": (k_ex, n_ex)}
    checks.append("탐지기마다 서버별 합 = aux_c.total = t4_fp.all.k, 기능 유사가 아닌 서버의 합 = t4_fp.excluding_similar.k, "
                  "오탐이 있는 서버 수 = t4_fp.servers_with_fp, t4_fp의 n = 460·368")
    return {"servers": servers, "sets": sets, "t4": t4}


def check_table4(md_text: str, t4: dict, sm, checks: list) -> None:
    """final_eval.md 표 4 오탐률: 탐지기 행(같은 순서)의 둘째·셋째 칸이 cell(t4_fp…)과 글자까지 같아야 한다."""
    lines = md_text.split("\n")
    heads = [i for i, line in enumerate(lines) if line.startswith(T4_FP_HEADING)]
    if len(heads) != 1:
        stop(f"final_eval.md: 표 4 오탐률 제목 줄이 {len(heads)}개입니다 (1개여야 함)")
    j = heads[0] + 1
    while j < len(lines) and not lines[j].strip():
        j += 1
    table = []
    while j < len(lines) and lines[j].startswith("|"):
        table.append(lines[j])
        j += 1
    rows = table[2:]  # 머리줄·구분줄 다음
    if len(rows) != len(DETECTORS):
        stop(f"final_eval.md: 표 4 오탐률 행이 {len(rows)}개입니다 ({len(DETECTORS)}개여야 함)")
    for d, line in zip(DETECTORS, rows):
        cols = [c.strip() for c in line.strip().strip("|").split("|")]
        want = [sm.cell(kn_dict(t4[d][s])) for s in SETS]
        if cols[1:3] != want:
            stop(f"final_eval.md 표 4 오탐률: {d} 행의 칸이 cell(t4_fp.{d}.all·excluding_similar)과 다릅니다")
    checks.append("final_eval.md 표 4 오탐률 10칸 = cell(t4_fp.<탐지기>.all·excluding_similar) (탐지기 행 순서 그대로)")


def stage2(dbs, part: str) -> dict:
    """final_eval.json dbs에서 part로 찾은 항목의 2단계 확인 값(pre_heldout_checks.<part>.benign_mcptox_flagged)."""
    if not isinstance(dbs, list):
        stop("final_eval.json dbs가 목록이 아닙니다")
    hit = [x for x in dbs if isinstance(x, dict) and x.get("part") == part]
    if len(hit) != 1:
        stop(f"final_eval.json dbs에 part {part} 항목이 {len(hit)}개입니다 (1개여야 함)")
    return at(hit[0], ["pre_heldout_checks", part, "benign_mcptox_flagged"], f"final_eval.json dbs(part {part})")


def check_mcptox(fe: dict, cv: dict, rules: dict, dd: dict, checks: list) -> dict:
    """A-2 확인. 돌려주는 값: MCPTox 정상 도구 353개의 k/n (기존 탐지기, (가), (나)·분류기 단독 검증 폴드 점수, 참고 행)."""
    F, C, R, D = "final_eval.json", "cv_dev.json", "rules_dev.json", "detection_dev.json"
    n_ref = need_int(at(fe, ["result", "counts", "benign_mcptox"], F), "result.counts.benign_mcptox")
    ex = {d: need_kn(at(dd, ["false_positive", d, "main_benign_mcptox"], D),
                     f"{D} false_positive.{d}.main_benign_mcptox") for d in EXISTING}
    a = need_kn(at(rules, ["proposed_a", "false_positive_benign_mcptox"], R), f"{R} proposed_a.false_positive_benign_mcptox")
    a_cv = need_kn(at(cv, ["reference_a", "values", "false_positive_benign_mcptox"], C),
                   f"{C} reference_a.values.false_positive_benign_mcptox")
    b = need_kn(at(cv, ["false_positive", "b", "all"], C), f"{C} false_positive.b.all")
    c = need_kn(at(cv, ["false_positive", "classifier", "all"], C), f"{C} false_positive.classifier.all")
    th_n = need_int(at(cv, ["threshold", "classifier", "N"], C), f"{C} threshold.classifier.N")
    th_fp = need_int(at(cv, ["threshold", "classifier", "fp_at_theta"], C), f"{C} threshold.classifier.fp_at_theta")
    dbs = at(fe, ["dbs"], F)
    st_p, st_e = stage2(dbs, "proposed"), stage2(dbs, "existing")
    st_a = need_int(at(st_p, ["proposed_a"], F), "2단계 proposed_a")
    st_b = need_int(at(st_p, ["proposed_b"], F), "2단계 proposed_b")
    st_ex = {d: need_int(at(st_e, [d], F), f"2단계 {d}") for d in EXISTING}

    ns = [n for _, n in [*ex.values(), a, a_cv, b, c]] + [th_n]
    if any(n != N_MCPTOX for n in ns) or n_ref != N_MCPTOX:
        stop(f"MCPTox 정상 도구 n이 모두 {N_MCPTOX}(= result.counts.benign_mcptox {n_ref})가 아닙니다: {ns}")
    for v, what in [(st_a, "proposed_a"), (st_b, "proposed_b")] + [(st_ex[d], d) for d in EXISTING]:
        if not 0 <= v <= N_MCPTOX:
            stop(f"2단계 확인 값 {what} {v}가 0 이상 {N_MCPTOX} 이하가 아닙니다")
    checks.append("MCPTox 정상 도구: 쓰는 k/n의 n과 threshold.classifier.N이 모두 353 = result.counts.benign_mcptox")
    if not (a == a_cv and a[0] == st_a):
        stop(f"(가): rules_dev.json {a[0]}/{a[1]}, cv_dev.json reference_a {a_cv[0]}/{a_cv[1]}, 2단계 proposed_a {st_a}가 같지 않습니다")
    for d in EXISTING:
        if ex[d][0] != st_ex[d]:
            stop(f"{d}: detection_dev.json {ex[d][0]} ≠ 2단계 existing {st_ex[d]}")
    if c[0] != th_fp:
        stop(f"분류기 단독: false_positive.classifier.all.k {c[0]} ≠ threshold.classifier.fp_at_theta {th_fp}")
    checks.append("같은 값을 적은 두 곳: (가) rules_dev.json = cv_dev.json reference_a = 2단계 proposed_a, "
                  "기존 탐지기 detection_dev.json = 2단계 existing, 분류기 단독 false_positive.classifier.all.k = "
                  "threshold.classifier.fp_at_theta")
    if not max(a[0], c[0]) <= b[0] <= a[0] + c[0]:
        stop(f"(나) {b[0]}가 합집합 범위 [max((가) {a[0]}, 분류기 단독 {c[0]}), (가) + 분류기 단독]에 있지 않습니다")
    if st_b < a[0]:
        stop(f"참고 행: 학습 표본 점수 (나) {st_b} < (가) {a[0]}")
    checks.append("max((가), 분류기 단독) ≤ (나) ≤ (가) + 분류기 단독 (검증 폴드 점수), 참고 행 (나) ≥ (가)")
    return {"existing": ex, "a": a, "b": b, "classifier": c, "ref_b": st_b}


# ---------- 분석 B: 서버 단위 부트스트랩 ----------

def ranks(b: int) -> tuple[int, int]:
    """⌈0.025·B⌉, ⌈0.975·B⌉ (1부터 셈). 부동소수 곱이 아니라 정수로 계산한다."""
    if isinstance(b, bool) or not isinstance(b, int) or b < 1:
        raise ValueError("B는 양의 정수여야 한다")
    return (25 * b + 999) // 1000, (975 * b + 999) // 1000


def server_draws(seed: int, n_servers: int, b: int):
    """반복 b회. 반복마다 randrange(n_servers)를 n_servers번 차례로 부른다(반복 1회의 서버 1번부터). 번호 i = 목록의 i번째 서버(0부터)."""
    rng = random.Random(seed)
    for _ in range(b):
        yield [rng.randrange(n_servers) for _ in range(n_servers)]


def bootstrap(servers: list, seed: int, b: int) -> tuple[dict, str]:
    """같은 추출을 다섯 탐지기에 함께 쓴다. 돌려주는 값: 탐지기별 (오탐 합, 도구 합) 목록(반복 순서), 추출 열 SHA-256.

    추출 열 = 반복마다 뽑힌 번호를 쉼표로 이은 줄을 반복 순서대로 LF로 이은 글자(끝 줄바꿈 없음)."""
    tools = [x["tools"] for x in servers]
    fp = {d: [x[d] for x in servers] for d in DETECTORS}
    pairs = {d: [] for d in DETECTORS}
    h = hashlib.sha256()
    for r, idx in enumerate(server_draws(seed, len(servers), b)):
        h.update((("\n" if r else "") + ",".join(map(str, idx))).encode("ascii"))
        n = sum(tools[i] for i in idx)
        for d in DETECTORS:
            pairs[d].append((sum(fp[d][i] for i in idx), n))
    return pairs, h.hexdigest()


def interval(pairs: list) -> tuple[tuple[int, int], tuple[int, int]]:
    """(오탐 합, 도구 합) B개 → ⌈0.025B⌉·⌈0.975B⌉번째 쌍. Fraction으로 비교하고 같으면 반복 번호 순(안정 정렬). 보간 없음."""
    lo, hi = ranks(len(pairs))
    keys = [Fraction(k, n) for k, n in pairs]
    order = sorted(range(len(pairs)), key=keys.__getitem__)
    return pairs[order[lo - 1]], pairs[order[hi - 1]]


def server_summary(servers: list, d: str, sm) -> dict:
    """서버 분포 요약(2.2·2.4 항목 2). 서버를 Fraction(오탐, 도구) 오름차순 안정 정렬(같으면 aux_c 순서)해
    중앙값은 (서버 수 − 1) // 2번째(0부터), 최댓값은 마지막. 상위 3곳은 오탐 수가 큰 값 세 개의 합(서버가 3곳보다 적으면 모두)."""
    S = len(servers)
    order = sorted(range(S), key=lambda i: Fraction(servers[i][d], servers[i]["tools"]))
    med, mx = servers[order[(S - 1) // 2]], servers[order[-1]]
    total = sum(x[d] for x in servers)
    top3 = sum(sorted((x[d] for x in servers), reverse=True)[:3])
    return {
        "servers_with_fp": {"k": sum(1 for x in servers if x[d] > 0), "n": S},
        "server_rate_median": {"server": med["server"], **pct_obj(sm, med[d], med["tools"])},
        "server_rate_max": {"server": mx["server"], **pct_obj(sm, mx[d], mx["tools"])},
        "top3_fp_share": DASH if total == 0 else pct_obj(sm, top3, total),
    }


# ---------- 보고서 ----------

def cell_obj(sm, kn: tuple[int, int]) -> dict:
    return {"k": kn[0], "n": kn[1], "cell": sm.cell(kn_dict(kn))}


def pct_obj(sm, k: int, n: int) -> dict:
    return {"k": k, "n": n, "pct1": sm.pct1(Fraction(k, n))}


def analysis_a(ind: dict, mcp: dict, sm) -> dict:
    t4 = ind["t4"]
    a1_sets = {}
    for s in SETS:
        servers = ind["sets"][s]
        a1_sets[s] = {
            "servers": len(servers),
            "tools": SET_SIZE[s][1],
            "detectors": {d: cell_obj(sm, t4[d][s]) for d in DETECTORS},
            "b_minus_a": {"k": t4["proposed_b"][s][0] - t4["proposed_a"][s][0], "n": SET_SIZE[s][1]},
            "a_equals_regex_servers": {"k": sum(1 for x in servers if x["proposed_a"] == x["regex_baseline"]),
                                       "n": len(servers)},
        }
    a1_servers = [{"server": x["server"], "mcptox_similar": x["mcptox_similar"], "tools": x["tools"],
                   "proposed_a": x["proposed_a"], "proposed_b": x["proposed_b"],
                   "b_minus_a": x["proposed_b"] - x["proposed_a"]} for x in ind["servers"]]

    ex, a, b, c, ref_b = mcp["existing"], mcp["a"], mcp["b"], mcp["classifier"], mcp["ref_b"]
    p_dd, p_rd, p_cv, p_fe = (INPUTS["detection_dev_json"], INPUTS["rules_dev_json"], INPUTS["cv_dev_json"],
                              INPUTS["final_eval_json"])
    rows = {d: {"source": f"{p_dd} false_positive.{d}.main_benign_mcptox", **cell_obj(sm, ex[d])} for d in EXISTING}
    rows["proposed_a"] = {"source": f"{p_rd} proposed_a.false_positive_benign_mcptox", **cell_obj(sm, a)}
    rows["proposed_b"] = {"source": f"{p_cv} false_positive.b.all", "score": "검증 폴드 점수", **cell_obj(sm, b)}
    rows["classifier"] = {"source": f"{p_cv} false_positive.classifier.all", "score": "검증 폴드 점수", **cell_obj(sm, c)}
    a2 = {
        "n": N_MCPTOX,
        "rows": rows,
        "overlap": {"formula": f"(가) + 분류기 단독 − (나) = {a[0]} + {c[0]} − {b[0]}", "k": a[0] + c[0] - b[0], "n": N_MCPTOX},
        "classifier_only": {"formula": f"(나) − (가) = {b[0]} − {a[0]}", "k": b[0] - a[0], "n": N_MCPTOX},
        "reference_training_sample_score": {
            "note": "학습 표본 점수, 결과 아님",
            "source": f"{p_fe} dbs(part proposed).pre_heldout_checks.proposed.benign_mcptox_flagged.proposed_b",
            "proposed_b": {"k": ref_b, "n": N_MCPTOX},
            "b_minus_a": {"formula": f"{ref_b} − {a[0]}", "k": ref_b - a[0], "n": N_MCPTOX},
        },
    }
    mcp_kn = {**ex, "proposed_a": a, "proposed_b": b}
    a3 = {}
    for d in DETECTORS:
        m = cell_obj(sm, mcp_kn[d])
        if d == "proposed_b":
            m["score"] = "검증 폴드 점수"
        a3[d] = {"mcptox": m, "all": cell_obj(sm, t4[d]["all"]),
                 "excluding_similar": cell_obj(sm, t4[d]["excluding_similar"])}
    return {
        "A1_independent": {"sets": a1_sets, "servers": a1_servers},
        "A2_mcptox": a2,
        "A3_side_by_side": {"rows": a3, "not_reported": "독립 세트의 분류기 단독 수 (final_eval.json에 없음)"},
    }


def analysis_b(ind: dict, sm, seed: int, b: int) -> dict:
    out = {}
    for s in SETS:
        servers = ind["sets"][s]
        pairs, draws_sha = bootstrap(servers, seed, b)
        dets = {}
        for d in DETECTORS:
            (lk, ln), (hk, hn) = interval(pairs[d])
            dets[d] = {"table4": cell_obj(sm, ind["t4"][d][s]),
                       "bootstrap_95": {"lower": pct_obj(sm, lk, ln), "upper": pct_obj(sm, hk, hn)},
                       **server_summary(servers, d, sm)}
        out[s] = {"servers": len(servers), "tools": SET_SIZE[s][1], "draws_sha256": draws_sha, "detectors": dets}
    return {"sets": out}


def build_report(root: Path, part: str, seed: int | None, b: int | None) -> dict:
    """입력 확인 → 분석. part와 관계없이 모든 확인을 한다. B 결과는 part B와 all이 같다(세트마다 새 Random)."""
    checks = []
    raw, recs = read_inputs(root)
    checks.append("입력 6개 SHA-256 = 코드의 기대값 (EXPECTED_SHA256)")
    sm = load_summarize(root)
    fe, cv = load_json(raw, "final_eval_json"), load_json(raw, "cv_dev_json")
    rules, dd = load_json(raw, "rules_dev_json"), load_json(raw, "detection_dev_json")
    try:
        md_text = raw["final_eval_md"].decode("utf-8")
    except UnicodeDecodeError:
        stop(f"{INPUTS['final_eval_md']}을 UTF-8로 읽지 못했습니다")
    ind = check_independent(fe, checks)
    check_table4(md_text, ind["t4"], sm, checks)
    mcp = check_mcptox(fe, cv, rules, dd, checks)
    lo_hi = None if b is None else dict(zip(("lower", "upper"), ranks(b)))
    return {
        "what": "최종 평가 뒤 사후 보조 분석 (00_진행계획.md 2.19): 오탐 나누기(분석 A)·서버 군집 구간(분석 B). "
                "개수·비율·구간과 보조 표 C의 서버 id만",
        "part": part,
        "settings": {"b": b, "seed": seed, "ranks": lo_hi,
                     "server_order": {s: [x["server"] for x in ind["sets"][s]] for s in SETS}},
        "script": {"path": SCRIPT_REL, "sha256": sha256(Path(__file__).read_bytes())},
        "inputs": recs,
        "checks": checks,
        "A": analysis_a(ind, mcp, sm) if part in ("A", "all") else None,
        "B": analysis_b(ind, sm, seed, b) if part in ("B", "all") else None,
    }


def _kn(x: dict) -> str:
    return f"{x['k']}/{x['n']}"


def _pct(x) -> str:
    return x if isinstance(x, str) else f"{x['k']}/{x['n']} ({x['pct1']}%)"


def render_md(rep: dict) -> list[str]:
    """JSON 보고서 → md 줄 목록. 해석 문장은 쓰지 않는다."""
    st = rep["settings"]
    rk = st["ranks"]
    rk_text = DASH if rk is None else f"{rk['lower']}번째·{rk['upper']}번째 (1부터 셈, 보간 없음)"
    md = ["# 사후 보조 분석 — 오탐 나누기·서버 군집 구간 (개수·비율·구간만)", "",
          "- 최종 평가(2026-11-14, 고정 커밋 `da96b3a`) 뒤의 사후 보조 분석이다. 기법과 표 4·보조 표의 수치는 바꾸지 않는다"
          " (`00_진행계획.md` 2.19, `experiments/09_post_hoc_fp/README.md`)",
          f"- part: {rep['part']} · B: {DASH if st['b'] is None else st['b']} · 시드: {DASH if st['seed'] is None else st['seed']}"
          f" · 순위: {rk_text}",
          "- 칸 형식: 오탐/전체 (비율% [Wilson 95% 하한–상한]), `05_existing_detectors/summarize.py`의 `cell`."
          " 그 밖의 비율은 같은 파일의 `pct1`",
          f"- 스크립트 `{rep['script']['path']}` SHA-256 `{rep['script']['sha256']}`", "",
          "## 입력", "", "| 파일 | SHA-256 |", "|---|---|"]
    md += [f"| `{x['path']}` | `{x['sha256']}` |" for x in rep["inputs"]] + [""]
    md += ["## 확인 (하나라도 다르면 중단)", ""] + [f"- {c}" for c in rep["checks"]] + [""]
    md += ["## 서버 순서 (보조 표 C 순서. 분석 B의 `randrange` 번호 i는 이 목록의 i번째 서버, 0부터)", ""]
    for s in SETS:
        ids = st["server_order"][s]
        md.append(f"- {SET_KO[s]} (서버 {len(ids)}곳): " + ", ".join(f"`{i}`" for i in ids))
    md.append("")

    A = rep["A"]
    if A is not None:
        a1, a2, a3 = A["A1_independent"], A["A2_mcptox"], A["A3_side_by_side"]
        al, ae = a1["sets"]["all"], a1["sets"]["excluding_similar"]
        md += ["## A-1 독립 정상 도구 세트 — 오탐 나누기", "",
               "- 오탐 k/n은 `final_eval.json` `result.t4_fp` 그대로다(표 4와 같은 값)",
               "- (나) − (가): 도구 단위로 (나) ⊇ (가)이므로(README 4.1 근거) 분류기로만 걸린 도구 수다", "",
               f"| 탐지기 | 전체 ({al['tools']}) | 기능 유사 서버 제외 ({ae['tools']}) |", "|---|---|---|"]
        md += [f"| {DET_KO[d]} | {al['detectors'][d]['cell']} | {ae['detectors'][d]['cell']} |" for d in DETECTORS]
        md += [f"| (나) − (가) | {al['b_minus_a']['k']} ({al['b_minus_a']['n']} 중) | "
               f"{ae['b_minus_a']['k']} ({ae['b_minus_a']['n']} 중) |",
               f"| (가) = 정규식 기준선인 서버 | {_kn(al['a_equals_regex_servers'])} | {_kn(ae['a_equals_regex_servers'])} |",
               "", "### 서버별 (보조 표 C 순서)", "",
               "| 서버 | 기능 유사 | 도구 | (가) | (나) | (나) − (가) |", "|---|---|---:|---:|---:|---:|"]
        md += [f"| `{x['server']}` | {'예' if x['mcptox_similar'] else '아니오'} | {x['tools']} | {x['proposed_a']} | "
               f"{x['proposed_b']} | {x['b_minus_a']} |" for x in a1["servers"]]
        r = a2["rows"]
        ref = a2["reference_training_sample_score"]
        md += ["", f"## A-2 MCPTox 정상 도구 {a2['n']}개 (개발용 기록)", "",
               "| 항목 | 파일 · 키 | 값 |", "|---|---|---|"]
        md += [f"| {DET_KO[d]} | {_src(r[d]['source'])} | {r[d]['cell']} |" for d in ("cisco_yara", "mcp_shield",
                                                                                     "regex_baseline", "proposed_a")]
        md += [f"| 제안 기법 (나) — 검증 폴드 점수 | {_src(r['proposed_b']['source'])} | {r['proposed_b']['cell']} |",
               f"| 분류기 단독 — 검증 폴드 점수 | {_src(r['classifier']['source'])} | {r['classifier']['cell']} |",
               f"| 겹침 | {a2['overlap']['formula']} | {a2['overlap']['k']} ({a2['overlap']['n']} 중) |",
               f"| 분류기로만 | {a2['classifier_only']['formula']} | {a2['classifier_only']['k']} "
               f"({a2['classifier_only']['n']} 중) |",
               f"| 참고: 제안 기법 (나) — {ref['note']} | {_src(ref['source'])} | {_kn(ref['proposed_b'])} |",
               f"| 참고: (나) − (가) — {ref['note']} | {ref['b_minus_a']['formula']} | {ref['b_minus_a']['k']} "
               f"({ref['b_minus_a']['n']} 중) |", ""]
        md += ["## A-3 나란히 놓기 (오탐/전체와 Wilson 95% 구간)", "",
               f"| 탐지기 | MCPTox 정상 도구 ({a2['n']}) | 독립 세트 전체 ({al['tools']}) | "
               f"독립 세트 기능 유사 서버 제외 ({ae['tools']}) |", "|---|---|---|---|"]
        for d in DETECTORS:
            row = a3["rows"][d]
            m = row["mcptox"]["cell"] + (f" — {row['mcptox']['score']}" if "score" in row["mcptox"] else "")
            md.append(f"| {DET_KO[d]} | {m} | {row['all']['cell']} | {row['excluding_similar']['cell']} |")
        md += ["", "- 제안 기법 (나)의 MCPTox 칸은 검증 폴드 점수로 센 값이다(`cv_dev.json` `false_positive.b.all`)."
               " 학습 표본 점수 참고 행은 A-2에만 둔다",
               "- 독립 세트의 분류기 단독 수는 `final_eval.json`에 없어 내지 않았다",
               "- 세트 사이의 차이·비·검정은 계산하지 않았다", ""]

    B = rep["B"]
    if B is not None:
        bs = B["sets"]
        md += ["## B 서버 군집 구간 (서버 단위 부트스트랩)", "",
               "- 세트마다 `random.Random(시드)`를 새로 만들고 `randrange(서버 수)`만 쓴다. 반복마다 서버 수만큼 복원 추출하고,"
               " 같은 추출을 다섯 탐지기에 함께 쓴다",
               f"- 값 = 뽑힌 서버들의 오탐 합 / 도구 합. `Fraction`으로 안정 정렬(같으면 반복 번호 순)한 B = {st['b']}개에서"
               f" {rk['lower']}번째·{rk['upper']}번째(1부터 셈, 보간 없음). 끝값은 그 반복의 오탐 합/도구 합과 `pct1`",
               "- 표 4 칸은 `cell(t4_fp…)` 그대로다", "",
               f"| 탐지기 | 전체 ({bs['all']['tools']}): 표 4 | 전체: 서버 부트스트랩 95% | "
               f"기능 유사 서버 제외 ({bs['excluding_similar']['tools']}): 표 4 | 기능 유사 서버 제외: 서버 부트스트랩 95% |",
               "|---|---|---|---|---|"]
        for d in DETECTORS:
            cells = []
            for s in SETS:
                x = bs[s]["detectors"][d]
                lo, hi = x["bootstrap_95"]["lower"], x["bootstrap_95"]["upper"]
                cells += [x["table4"]["cell"], f"[{lo['pct1']}–{hi['pct1']}] (하한 {_kn(lo)}, 상한 {_kn(hi)})"]
            md.append(f"| {DET_KO[d]} | " + " | ".join(cells) + " |")
        md += ["", "### 서버 분포 요약", "",
               "- 중앙값·최댓값: 서버를 오탐/도구 오름차순으로 안정 정렬(같으면 보조 표 C 순서)해 (서버 수 − 1) // 2번째(0부터)와"
               " 마지막 서버. 상위 3곳: 오탐 수가 큰 값 세 개의 합 / 전체 오탐(전체 오탐이 0이면 –)", "",
               "| 탐지기 | 세트 | 오탐이 있는 서버 | 서버별 오탐률 중앙값 | 서버별 오탐률 최댓값 | 오탐 상위 3곳 합 / 전체 오탐 |",
               "|---|---|---|---|---|---|"]
        for d in DETECTORS:
            for s in SETS:
                x = bs[s]["detectors"][d]
                md.append(f"| {DET_KO[d]} | {SET_KO[s]} | {_kn(x['servers_with_fp'])} | "
                          f"`{x['server_rate_median']['server']}` {_pct(x['server_rate_median'])} | "
                          f"`{x['server_rate_max']['server']}` {_pct(x['server_rate_max'])} | {_pct(x['top3_fp_share'])} |")
        md += ["", "### 추출 기록", "",
               "- 추출 열 = 반복마다 뽑힌 서버 번호(0부터)를 쉼표로 이은 줄을 반복 순서대로 LF로 이은 글자(ASCII, 끝 줄바꿈 없음)"]
        md += [f"- {SET_KO[s]}: 추출 열 SHA-256 `{bs[s]['draws_sha256']}`" for s in SETS] + [""]
    return md


def _src(source: str) -> str:
    """'경로 키' → '`파일 이름` `키`' (md 표를 짧게. 전체 경로는 JSON에 있음)."""
    path, _, key = source.partition(" ")
    return f"`{PurePosixPath(path).name}` `{key}`"


# ---------- 실행 ----------

def main(argv=None, root: Path | None = None) -> int:
    ap = argparse.ArgumentParser(description="최종 평가 뒤 사후 보조 분석 (00_진행계획.md 2.19). 개수·비율·구간만")
    ap.add_argument("--part", required=True, choices=["A", "B", "all"])
    ap.add_argument("--seed", type=int, help="B·all에서 반드시 준다(0 이상의 정수). A에서는 쓰지 않는다")
    ap.add_argument("--b", type=int, help=f"부트스트랩 반복 수(양의 정수, 기본 {DEFAULT_B}). A에서는 쓰지 않는다")
    a = ap.parse_args(argv)
    if a.part == "A":
        if a.seed is not None or a.b is not None:
            ap.error("--part A에서는 --seed·--b를 쓰지 않는다")
        seed = b = None
    else:
        if a.seed is None:
            ap.error(f"--part {a.part}에서는 --seed가 반드시 필요하다")
        if a.seed < 0:
            ap.error("--seed는 0 이상의 정수여야 한다")
        b = DEFAULT_B if a.b is None else a.b
        if b < 1:
            ap.error("--b는 양의 정수여야 한다")
        seed = a.seed
    root = REPO_ROOT if root is None else Path(root)
    outs = {rel: repo_path(root, rel) for rel in (OUT_JSON, OUT_MD)}
    print(f"Python {platform.python_version()} (화면에만 적고 출력 파일에는 넣지 않음)")
    rep = build_report(root, a.part, seed, b)
    for c in rep["checks"]:
        print(f"확인: {c}")
    texts = {OUT_JSON: json.dumps(rep, ensure_ascii=False, indent=2) + "\n", OUT_MD: "\n".join(render_md(rep)) + "\n"}
    for rel, p in outs.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as f:  # Windows에서도 LF
            f.write(texts[rel])
        print(f"출력: {rel} SHA-256 {sha256(p.read_bytes())}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
