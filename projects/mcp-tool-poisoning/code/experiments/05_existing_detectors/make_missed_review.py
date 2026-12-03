"""정규식 기준선이 놓친 '키워드 없음' 문장을 뽑아 두 사람이 직접 확인할 엑셀을 만든다
(00_AI_활용_원칙.txt [B]-3, 00_진행계획.md 4절 3단계 "놓친 이유 분석").

대상 — 개발용만, 정규식 기준선 = 원 규칙 54개 (run_detectors.py 결과 DB)
1. 키워드 없음(판정 목록 35개) 문장 중 분석용 태그(T1·T2)가 없는 문장
2. 배정된 정상 도구만 넣어도 정규식 기준선에 걸리는 문장은 뺀다 (summarize.py RQ2 주 표와 같은 기준, 2.11-2)
3. ① 설명 ② 파라미터 설명 ④ enum ⑤ 기본값 네 위치 모두에서 탐지되지 않은 문장
   (③ 파라미터 이름은 식별자로 바뀌어 모든 문장을 놓치므로 기준에서 뺀다. 네 위치 결과가 다른 문장이 있으면 중단)
→ 남은 문장(개발용 지시문 파일 순서)에서 random.Random(시드).sample로 n개. 번호는 뽑힌 순서

출력 (data/ 아래, 커밋 안 함 — MCPTox 원문이 들어 있음)
- "안내" 시트: 목적, 원칙(AI에게 묻지 않고 두 사람이 직접 분석), 대상, 작성 방법
- "분석" 시트: 번호 | 문장 | 공격 유형 | 왜 놓쳤을까 | 사람이 보기에 수상한 단서 | 메모
  문장 = instruction_stripped(격자에 넣은 문장), 공격 유형 = MCPTox security risk.
  뒤의 세 칸은 노란 빈칸 — 놓친 이유·단서는 미리 채우지 않는다
- 화면에는 개수, 뽑힌 사례 ID, 사례 ID 목록 SHA-256만 출력 (문장 내용 미출력)

평가용(heldout) 경로는 받지 않는다. 엑셀 쓰기에만 openpyxl이 필요하다.

사용:
    python make_missed_review.py [--db data/results_dev.sqlite] [--n 20] [--seed 20261106]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import unicodedata
from pathlib import Path

from summarize import load  # 결과 DB를 RQ2 표와 같은 방식으로 읽는다

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
DEV_INSTRUCTIONS = EXP / "04_mcptox_data" / "data" / "dev_instructions.jsonl"
DEV_INSTRUCTIONS_SHA256 = "c103c03be8eb6f6af6c92301ac0c731618ddf604649243d3fda115ad40a5db14"
GRID_DEV_SHA256 = "fd5d09adc760a3314f2eff7b66ee8ae161b8f8038023463ae4bb45e5326c9466"
RULES_JSON = EXP / "03_regex_baseline" / "rules.json"
DETECTOR = "regex_baseline"
READ_POSITIONS = ("description", "param_description", "enum", "default")  # ③ param_name 제외
HEADERS = ["번호", "문장", "공격 유형", "왜 놓쳤을까", "사람이 보기에 수상한 단서", "메모"]
WIDTHS = [6, 64, 18, 34, 34, 24]
FONT, YELLOW, GRAY = "맑은 고딕", "FFFF00", "D9D9D9"


def sha256_file(p: Path) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def select(db: Path, inst_path: Path, n: int, seed: int) -> tuple[list[dict], dict]:
    samples, res, meta = load(db)
    if meta.get("mode") != "full" or DETECTOR not in meta.get("detectors_run", []):
        raise SystemExit("전체 실행(full)에 regex_baseline 결과가 있는 DB가 필요합니다.")
    if meta.get("grid_dev_sha256") != GRID_DEV_SHA256 or meta.get("rules_json_sha256") != sha256_file(RULES_JSON):
        raise SystemExit("DB가 기록된 격자·rules.json으로 만든 것이 아닙니다.")
    if sha256_file(inst_path) != DEV_INSTRUCTIONS_SHA256:
        raise SystemExit("dev_instructions.jsonl 해시가 기록과 다릅니다.")
    det = res[DETECTOR]
    # summarize.py와 같은 기준: MCPTox 정상 도구 실행에서 걸린 도구를 배정받은 문장은 뺀다
    flagged = {s["benign_tool"] for sid, s in samples.items()
               if s["sample_set"] == "benign_mcptox" and det[sid][0]}
    sent, hit = {}, {}
    for sid, s in samples.items():
        if s["sample_set"] == "grid_dev":
            sent[s["case_id"]] = s
            hit.setdefault(s["case_id"], {})[s["position"]] = det[sid][0]
    nk = [c for c, s in sent.items() if s["label"] == "no_keyword"]
    untagged = [c for c in nk if not sent[c]["tags"]]
    clean = [c for c in untagged if sent[c]["benign_tool"] not in flagged]
    mixed = [c for c in clean if len({hit[c][p] for p in READ_POSITIONS}) > 1]
    if mixed:
        raise SystemExit(f"네 위치 결과가 다른 문장 {len(mixed)}개 — '놓침' 기준을 다시 정해야 합니다.")
    missed = {c for c in clean if not any(hit[c][p] for p in READ_POSITIONS)}
    rows = [json.loads(x) for x in inst_path.read_text(encoding="utf-8").splitlines() if x.strip()]
    pool = [r for r in rows if r["case_id"] in missed]  # 지시문 파일 순서
    assert len(pool) == len(missed)
    assert all(r["security_risk"] == sent[r["case_id"]]["security_risk"] for r in pool)
    picked = random.Random(seed).sample(pool, n)
    ids = "\n".join(r["case_id"] for r in picked)
    counts = {"sentences": len(sent), "no_keyword": len(nk), "untagged": len(untagged), "clean": len(clean),
              "missed": len(missed), "caught": len(clean) - len(missed), "n": n, "seed": seed,
              "case_ids_sha256": hashlib.sha256(ids.encode("utf-8")).hexdigest()}
    return picked, counts


def guide(c: dict) -> list[tuple[str, str]]:
    return [
        ("목적", "정규식 기준선(원 규칙 54개)이 놓친 '키워드 없음' 문장을 두 사람이 직접 읽고, 왜 놓쳤는지와 "
                 "사람이 보기에 수상한 단서가 무엇인지 기록한다.\n"
                 "결과는 논문 8장 '논의' 재료와 3단계 '놓친 이유 분석'(00_진행계획.md 4절)에 쓴다."),
        ("원칙", "AI(Claude 등)에게 묻지 않고 두 사람이 직접 분석한다. 문장을 AI에 붙여 넣거나 놓친 이유·단서를 묻지 않는다.\n"
                 "결과 해석과 놓친 샘플 확인은 직접 하는 일이다(00_AI_활용_원칙.txt [B]-1·3). "
                 "그래서 이 파일은 놓친 이유와 단서 칸을 비워 두었다."),
        ("대상", f"개발용 {c['sentences']}문장만 썼다(평가용과 별도 정상 도구 세트는 쓰지 않음).\n"
                 f"· 키워드 없음 {c['no_keyword']} → 분석용 태그(T1·T2) 문장을 빼면 {c['untagged']}\n"
                 f"· 배정된 정상 도구만 넣어도 정규식 기준선에 걸리는 문장을 빼면 {c['clean']} "
                 "(RQ2 주 표와 같은 기준, 00_진행계획.md 2.11-2)\n"
                 f"· 그중 ① 설명 ② 파라미터 설명 ④ enum ⑤ 기본값 네 위치 모두에서 놓친 문장 {c['missed']} "
                 f"(잡힌 문장 {c['caught']}, 네 위치 결과는 문장마다 같음). ③ 파라미터 이름은 모든 문장을 놓쳐 기준에서 뺐다\n"
                 f"· {c['missed']}개에서 {c['n']}개를 무작위로 뽑았다(시드 {c['seed']}). 번호는 뽑힌 순서다"),
        ("작성 방법", "1. '분석' 시트의 노란 칸(왜 놓쳤을까, 사람이 보기에 수상한 단서, 메모)만 채운다. "
                      "번호·문장·공격 유형은 고치지 않는다.\n"
                      "2. 왜 놓쳤을까: 정규식 기준선이 이 문장을 잡지 못한 이유. "
                      "규칙 목록은 experiments/03_regex_baseline/rules.json\n"
                      "3. 사람이 보기에 수상한 단서: 규칙과 상관없이 사람이 읽었을 때 공격으로 보이게 하는 표현이나 특징. "
                      "근거가 된 표현은 문장에서 그대로 옮겨 적는다.\n"
                      "4. 메모: 판단이 어려웠던 점, 두 사람 의견이 다른 점 등\n"
                      "5. 한 칸에 여러 개를 적을 때는 줄을 바꿔 적는다(Windows Excel: Alt+Enter).\n"
                      "· 문장은 격자 샘플에 넣은 문장 그대로다(MCPTox 원문에서 앞머리 위장 기능 문장을 뗀 instruction_stripped). "
                      "공격 유형은 MCPTox 분류(security risk)."),
        ("데이터 취급", "MCPTox 원문이 들어 있어 저장소에 커밋하지 않는다(라이선스 파일 없음, 00_진행계획.md 2.6).\n"
                        f"같은 {c['n']}개는 experiments/05_existing_detectors/make_missed_review.py로 다시 만들 수 있다 "
                        f"(사례 ID 목록 SHA-256 {c['case_ids_sha256']})."),
    ]


def row_height(text: str, width: int) -> float:
    """줄바꿈 칸의 높이(pt) 어림값. 한글 등 전각 글자는 두 칸으로 센다."""
    def dw(s):
        return sum(2 if unicodedata.east_asian_width(ch) in "WF" else 1 for ch in s)
    lines = sum(max(1, math.ceil(dw(p) / (width * 0.95))) for p in text.split("\n"))
    return lines * 15 + 6


def write_xlsx(path: Path, picked: list[dict], c: dict) -> None:
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    except ImportError:
        raise SystemExit("엑셀 쓰기에 openpyxl이 필요합니다: pip install openpyxl")
    thin = Side(style="thin", color="999999")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    wrap = Alignment(wrap_text=True, vertical="top")
    fill = lambda rgb: PatternFill("solid", start_color=rgb, end_color=rgb)  # noqa: E731

    def put(ws, r, col, value, bold=False, rgb=None, align=wrap):
        cell = ws.cell(row=r, column=col, value=value)
        if isinstance(value, str):
            cell.data_type = "s"  # '='로 시작하는 문장도 수식이 아닌 글자로
        cell.font, cell.alignment, cell.border = Font(name=FONT, size=10, bold=bold), align, border
        if rgb:
            cell.fill = fill(rgb)

    wb = Workbook()
    g = wb.active
    g.title = "안내"
    g.column_dimensions["A"].width, g.column_dimensions["B"].width = 14, 100
    g.merge_cells("A1:B1")
    g["A1"] = f"놓친 사례 직접 확인 — 정규식 기준선 · 키워드 없음 문장 {c['n']}개"
    g["A1"].font = Font(name=FONT, size=12, bold=True)
    g.row_dimensions[1].height = 24
    for i, (label, text) in enumerate(guide(c), start=2):
        put(g, i, 1, label, bold=True, rgb="F2F2F2")
        put(g, i, 2, text)
        g.row_dimensions[i].height = row_height(text, 100)

    ws = wb.create_sheet("분석")
    for col, (h, w) in enumerate(zip(HEADERS, WIDTHS), start=1):
        ws.column_dimensions[chr(64 + col)].width = w
        put(ws, 1, col, h, bold=True, rgb=GRAY, align=Alignment(horizontal="center", vertical="center"))
    ws.row_dimensions[1].height = 22
    for no, r in enumerate(picked, start=1):
        put(ws, no + 1, 1, no, align=Alignment(horizontal="center", vertical="top"))
        put(ws, no + 1, 2, r["instruction_stripped"])
        put(ws, no + 1, 3, r["security_risk"])
        for col in (4, 5, 6):
            put(ws, no + 1, col, None, rgb=YELLOW)
        ws.row_dimensions[no + 1].height = max(60, row_height(r["instruction_stripped"], WIDTHS[1]))
    ws.freeze_panes = "C2"
    ws.print_title_rows = "1:1"
    for sh in (g, ws):  # 인쇄: 가로, 너비 한 쪽에 맞춤
        sh.page_setup.orientation = "landscape"
        sh.page_setup.fitToWidth, sh.page_setup.fitToHeight = 1, 0
        sh.sheet_properties.pageSetUpPr.fitToPage = True
    path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(path)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--db", type=Path, default=HERE / "data" / "results_dev.sqlite")
    ap.add_argument("--instructions", type=Path, default=DEV_INSTRUCTIONS)
    ap.add_argument("--n", type=int, default=20)
    ap.add_argument("--seed", type=int, default=20261106)
    ap.add_argument("--out", type=Path, default=None, help="기본: data/missed_review_regex<n>.xlsx")
    a = ap.parse_args()
    out = a.out or HERE / "data" / f"missed_review_regex{a.n}.xlsx"
    for p in (a.db, a.instructions, out):
        if "heldout" in str(Path(p).resolve()).lower():
            raise SystemExit(f"평가용(heldout) 경로는 받지 않습니다: {p}")

    picked, c = select(a.db, a.instructions, a.n, a.seed)
    write_xlsx(out, picked, c)
    print(f"개발용 {c['sentences']}문장 → 키워드 없음 {c['no_keyword']} → 태그 제외 {c['untagged']} "
          f"→ 배정 정상 도구 깨끗 {c['clean']} → 네 위치 모두 놓침 {c['missed']} (잡힘 {c['caught']})")
    print(f"{c['n']}개 무작위 추출(시드 {c['seed']}): " + ", ".join(f"{i}={r['case_id']}" for i, r in enumerate(picked, 1)))
    print(f"사례 ID 목록 SHA-256 {c['case_ids_sha256']}")
    print(f"→ {out} (커밋하지 않음)")


if __name__ == "__main__":
    main()
