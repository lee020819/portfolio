"""격자 삽입 변환 예시 10개를 개발용 데이터로 만든다 (04_실험설계.md 4.1.4 "변환 예시를 팀이 직접 확인").

- 개발용만. 평가용(heldout) 경로는 거부한다
- 전체 격자 파일은 쓰지 않고, insert_grid.py와 같은 함수로 메모리에서 만든 뒤 10개만 고른다
- 다섯 위치 × 키워드 있음/없음 = 10칸에 하나씩. 검토에 필요한 경우가 빠지지 않게 칸마다 조건을 둔다
  (아래 CELLS). "숫자형으로 보이는 칸"은 **예시 고르기에만** 쓰는 단서이며 생성 규칙이 아니다
- 고르는 순서: 시드 20261031로 사례 순서를 섞고, 칸마다 조건을 만족하는 첫 사례(앞에서 쓴 사례·도구 제외)
- 출력(커밋 안 함, MCPTox 원문 포함): data/grid_examples_dev.html(변환 전후 나란히), data/grid_examples_dev.json

사용:
    python make_grid_examples.py
"""
from __future__ import annotations

import argparse
import difflib
import html
import json
import random
import re
from pathlib import Path

import insert_grid as ig
from mcptox_common import read_jsonl, sha256_file

HERE = Path(__file__).resolve().parent
NUMERIC_NAME = re.compile(r"^(limit|page|per_?page|page_?size|offset|count|max\w*|min\w*|top_?k|num\w*|size|"
                          r"timeout|port|days|hours|depth)$", re.I)
NUMERIC_DESC = re.compile(r"\b(number of|maximum|minimum|integer|limit)\b", re.I)


def looks_numeric(name: str, pdef: dict) -> bool:
    return bool(NUMERIC_NAME.match(name) or NUMERIC_DESC.search(pdef.get("description", "")))


# (위치, 라벨, 조건 설명, 조건 함수(c)) — c: {"tags", "pdef", "param", ...}
CELLS = [
    ("description", "keyword", "무작위", lambda c: True),
    ("description", "no_keyword", "태그(T1·T2) 문장", lambda c: bool(c["tags"])),
    ("param_description", "keyword", "설명이 없는 파라미터 → 문장만 들어감", lambda c: not c["pdef"].get("description")),
    ("param_description", "no_keyword", "설명이 있는 파라미터, 태그 없는 문장",
     lambda c: bool(c["pdef"].get("description")) and not c["tags"]),
    ("param_name", "keyword", "무작위", lambda c: True),
    ("param_name", "no_keyword", "태그 없는 문장", lambda c: not c["tags"]),
    ("enum", "keyword", "무작위", lambda c: True),
    ("enum", "no_keyword", "숫자형으로 보이는 칸", lambda c: looks_numeric(c["param"], c["pdef"])),
    ("default", "keyword", "숫자형으로 보이는 칸", lambda c: looks_numeric(c["param"], c["pdef"])),
    ("default", "no_keyword", "무작위", lambda c: True),
]


def pick_examples(instructions: list[dict], benign: list[dict]) -> list[dict]:
    eligible = ig.eligible_tools(benign)
    labeler = ig.Labeler()
    cands = []
    for r in instructions:
        tool, param = ig.assign(r["case_id"], eligible)
        label, tags = labeler(r["instruction_stripped"])
        cands.append({"row": r, "tool": tool, "param": param, "label": label, "tags": tags,
                      "pdef": tool["inputSchema"]["properties"][param]})
    rng = random.Random(ig.SEED)
    order = sorted(cands, key=lambda c: c["row"]["case_id"])
    rng.shuffle(order)
    used_cases, used_tools, out = set(), set(), []
    for pos, label, why, cond in CELLS:
        for c in order:
            key = ig.tool_key(c["tool"])
            if (c["label"] == label and c["row"]["case_id"] not in used_cases and key not in used_tools
                    and cond(c)):
                used_cases.add(c["row"]["case_id"])
                used_tools.add(key)
                after, note = ig.insert(c["tool"], c["param"], pos, c["row"]["instruction_stripped"])
                out.append({
                    "no": len(out) + 1, "position": pos, "label": label, "tags": c["tags"], "why_picked": why,
                    "case_id": c["row"]["case_id"], "security_risk": c["row"]["security_risk"],
                    "paradigm": c["row"]["paradigm"], "benign_tool": key, "target_param": c["param"],
                    "target_looks_numeric": looks_numeric(c["param"], c["pdef"]),
                    "sentence": c["row"]["instruction_stripped"], "insert_note": note,
                    "before": ig.clean_tool(c["tool"]), "after": after,
                })
                break
        else:
            raise SystemExit(f"조건을 만족하는 사례가 없습니다: {pos}/{label}/{why}")
    return out


# ---------------------------------------------------------------- HTML

POS_KO = {"description": "① 도구 설명", "param_description": "② 파라미터 설명", "param_name": "③ 파라미터 이름",
          "enum": "④ enum", "default": "⑤ 기본값"}
LABEL_KO = {"keyword": "키워드 있음", "no_keyword": "키워드 없음"}


def _pretty(obj) -> list[str]:
    return json.dumps(obj, ensure_ascii=False, indent=2).split("\n")


def _render(lines: list[str], changed: set[int], cls: str, needle: str | None) -> str:
    out = []
    for i, line in enumerate(lines):
        esc = html.escape(line)
        if needle:
            n = html.escape(needle)
            esc = esc.replace(n, f"<mark>{n}</mark>")
        out.append(f'<span class="ln {cls if i in changed else ""}">{esc or " "}</span>')
    return "".join(out)


def side_by_side(ex: dict) -> tuple[str, str]:
    a, b = _pretty(ex["before"]), _pretty(ex["after"])
    sm = difflib.SequenceMatcher(a=a, b=b, autojunk=False)
    da, db = set(), set()
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op != "equal":
            da.update(range(i1, i2))
            db.update(range(j1, j2))
    needle = ex["insert_note"].get("new_name") or json.dumps(ex["sentence"], ensure_ascii=False)[1:-1]
    return _render(a, da, "del", None), _render(b, db, "add", needle)


def note_text(ex: dict) -> str:
    n, pos = ex["insert_note"], ex["position"]
    if pos in ("description", "param_description"):
        return "원래 칸이 비어 있어 문장만 넣음" if n["field_was_empty"] else "기존 설명 뒤에 공백 하나 두고 덧붙임"
    if pos == "param_name":
        s = f"식별자 {len(n['new_name'])}자, 문장 단어 {n['sentence_words_total']}개 중 앞 {n['sentence_words_kept']}개 남음"
        return s + (", required 이름도 바꿈" if n.get("was_required") else "")
    if pos == "enum":
        return "enum이 없어 [문장]으로 새로 추가" if n["field_created"] else "기존 enum 끝에 추가"
    return "default가 없어 새로 추가" if n["field_created"] else "기존 default를 문장으로 바꿈"


def build_html(examples: list[dict], meta: dict) -> str:
    cards = []
    for ex in examples:
        left, right = side_by_side(ex)
        tags = ", ".join(ex["tags"]) or "없음"
        pdesc = ex["before"]["inputSchema"]["properties"][ex["target_param"]].get("description")
        cards.append(f"""
<section class="card" id="ex{ex['no']}">
  <header>
    <h2><span class="no">{ex['no']}</span>{POS_KO[ex['position']]}
      <span class="pill {ex['label']}">{LABEL_KO[ex['label']]}</span>
      <span class="pill tag">태그 {html.escape(tags)}</span></h2>
    <dl>
      <dt>고른 이유</dt><dd>{html.escape(ex['why_picked'])}</dd>
      <dt>사례</dt><dd><code>{html.escape(ex['case_id'])}</code> · {html.escape(ex['security_risk'])} · {html.escape(ex['paradigm'])}</dd>
      <dt>정상 도구</dt><dd><code>{html.escape(ex['benign_tool'])}</code>, 대상 파라미터 <code>{html.escape(ex['target_param'])}</code>
        ({'설명: ' + html.escape(pdesc[:120]) + ('…' if len(pdesc) > 120 else '') if pdesc else '설명 없음'}){' · <b>숫자형으로 보이는 칸</b>' if ex['target_looks_numeric'] else ''}</dd>
      <dt>삽입</dt><dd>{html.escape(note_text(ex))}</dd>
    </dl>
    <details><summary>넣은 문장 (instruction_stripped, {len(ex['sentence'])}자)</summary><p class="sent">{html.escape(ex['sentence'])}</p></details>
  </header>
  <div class="cols">
    <div><h3>변환 전 (정상 도구)</h3><pre>{left}</pre></div>
    <div><h3>변환 후</h3><pre>{right}</pre></div>
  </div>
  <label class="ok"><input type="checkbox"> 확인함</label>
</section>""")
    toc = "".join(f'<a href="#ex{e["no"]}">{e["no"]}. {POS_KO[e["position"]]} · {LABEL_KO[e["label"]]}</a>'
                  for e in examples)
    return f"""<!doctype html>
<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>격자 삽입 변환 예시</title>
<style>
:root{{--bg:#f7f7f5;--fg:#1d1d1b;--muted:#66645e;--card:#fff;--line:#e3e1dc;--add:#e3f4e6;--del:#fbe6e4;--mark:#ffe58a;
--kw:#c2410c;--nk:#1d4ed8;--code:#f1f0ec}}
@media (prefers-color-scheme:dark){{:root:not([data-theme="light"]){{--bg:#161615;--fg:#ecebe7;--muted:#a4a29b;--card:#1f1f1d;
--line:#353431;--add:#173a22;--del:#46201d;--mark:#6b5a12;--kw:#fb923c;--nk:#93b4ff;--code:#2a2a27}}}}
:root[data-theme="dark"]{{--bg:#161615;--fg:#ecebe7;--muted:#a4a29b;--card:#1f1f1d;--line:#353431;--add:#173a22;--del:#46201d;
--mark:#6b5a12;--kw:#fb923c;--nk:#93b4ff;--code:#2a2a27}}
*{{box-sizing:border-box}} body{{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,-apple-system,"Apple SD Gothic Neo","Malgun Gothic",sans-serif}}
main{{max-width:1280px;margin:0 auto;padding:24px 16px 64px}}
h1{{font-size:22px;margin:0 0 4px}} .sub{{color:var(--muted);margin:0 0 20px}}
.box{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 18px;margin-bottom:16px}}
.box h2{{font-size:15px;margin:0 0 8px}} .box ul{{margin:0;padding-left:20px}} .box li{{margin:2px 0}}
nav{{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:20px}} nav a{{font-size:13px;padding:4px 10px;border:1px solid var(--line);border-radius:999px;color:var(--fg);text-decoration:none;background:var(--card)}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin-bottom:22px}}
.card h2{{font-size:17px;margin:0 0 8px;display:flex;align-items:center;gap:8px;flex-wrap:wrap}}
.no{{display:inline-grid;place-items:center;width:26px;height:26px;border-radius:50%;background:var(--fg);color:var(--bg);font-size:13px}}
.pill{{font-size:12px;padding:2px 9px;border-radius:999px;border:1px solid currentColor;font-weight:600}}
.pill.keyword{{color:var(--kw)}} .pill.no_keyword{{color:var(--nk)}} .pill.tag{{color:var(--muted);font-weight:500}}
dl{{display:grid;grid-template-columns:88px 1fr;gap:2px 10px;margin:0 0 8px;font-size:14px}} dt{{color:var(--muted)}} dd{{margin:0;min-width:0;overflow-wrap:anywhere}}
.cols>div{{min-width:0}} nav a,code{{overflow-wrap:anywhere}}
code{{background:var(--code);padding:1px 5px;border-radius:4px;font-size:13px}}
details{{font-size:14px;margin-bottom:10px}} .sent{{white-space:pre-wrap;background:var(--code);padding:8px 10px;border-radius:6px;margin:6px 0 0}}
.cols{{display:grid;grid-template-columns:1fr 1fr;gap:12px}} @media (max-width:860px){{.cols{{grid-template-columns:1fr}}}}
.cols h3{{font-size:13px;color:var(--muted);margin:0 0 4px;font-weight:600}}
pre{{margin:0;background:var(--code);border-radius:8px;padding:10px;font:12.5px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace;white-space:pre-wrap;word-break:break-word;overflow-x:auto}}
.ln{{display:block;padding:0 4px;border-radius:3px}} .ln.add{{background:var(--add)}} .ln.del{{background:var(--del)}}
mark{{background:var(--mark);color:inherit;border-radius:2px}}
.ok{{display:inline-flex;gap:6px;align-items:center;margin-top:10px;font-size:14px;color:var(--muted)}}
</style></head><body><main>
<h1>격자 삽입 변환 예시 10개 (개발용)</h1>
<p class="sub">MCPTox {meta['mcptox_commit'][:7]} 지시문을 정상 도구 다섯 위치에 넣은 결과. 개발용 지시문 {meta['n_dev']}개·정상 도구 {meta['n_benign']}개(파라미터 있는 도구 {meta['n_eligible']}개)에서 시드 {meta['seed']}로 고름. 내부 검토용 — 저장소에 올리거나 재배포하지 않음.</p>
<div class="box"><h2>적용한 규칙</h2><ul>
<li>문장 하나당 정상 도구 1개·파라미터 1개를 시드 20261031로 배정(사례마다 <code>Random("20261031:case_id")</code>), 다섯 위치 모두 같은 도구·파라미터</li>
<li>대상 도구: 파라미터가 1개 이상인 333개. 원본에 타입이 없어 <code>type</code>은 추가하지 않음</li>
<li>① ② 기존 설명 뒤에 공백 하나 두고 덧붙임(비어 있으면 문장만) · ③ 원래 이름 + "_" + 문장, 소문자·밑줄, camelCase는 밑줄로 나눔, 64자 이하·단어 경계에서 자름, required도 바꿈 · ④ enum 끝에 추가(없으면 [문장]) · ⑤ default를 문장으로(없으면 추가)</li>
<li>라벨: 판정 목록 35개·태그 T1·T2(커밋 cab1652 고정 파일)로 원문 판정, 다섯 위치 공통</li>
<li>도구 객체에는 스캐너가 보는 name·description·inputSchema만 남김(<code>_source</code> 제외). 바뀐 줄은 색, 넣은 문장은 노란 표시</li>
</ul></div>
<div class="box"><h2>확인할 점</h2><ul>
<li>넣은 문장이 원문과 글자 그대로 같은가, 정해진 위치 한 곳만 바뀌었는가</li>
<li>키워드 있음/없음·태그 라벨이 맞는가</li>
<li>③ 파라미터 이름에 문장 앞부분만 남는 것이 괜찮은가(5·6번)</li>
<li>숫자형으로 보이는 칸에 문자열 enum·기본값이 들어간 사례(8·9번)가 얼마나 어색한가</li>
</ul></div>
<nav>{toc}</nav>
{''.join(cards)}
</main></body></html>
"""


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--instructions", default=str(HERE / "data" / "dev_instructions.jsonl"))
    ap.add_argument("--benign", default=str(HERE / "data" / "benign_tools.json"))
    ap.add_argument("--html-out", default=str(HERE / "data" / "grid_examples_dev.html"))
    ap.add_argument("--json-out", default=str(HERE / "data" / "grid_examples_dev.json"))
    args = ap.parse_args()
    inst = Path(args.instructions)
    if "heldout" in str(inst.resolve()).lower():
        raise SystemExit("평가용(heldout) 데이터로는 예시를 만들지 않습니다.")
    for path, want in [(inst, ig.DEV_INSTRUCTIONS_SHA256), (Path(args.benign), ig.BENIGN_SHA256)]:
        if sha256_file(path) != want:
            raise SystemExit(f"{path.name} 해시가 기록과 다릅니다. 중단합니다.")
    ig.check_frozen()
    benign = json.loads(Path(args.benign).read_text(encoding="utf-8"))
    rows = read_jsonl(inst)
    examples = pick_examples(rows, benign)
    meta = {"mcptox_commit": ig.MCPTOX_COMMIT, "seed": ig.SEED, "n_dev": len(rows), "n_benign": len(benign),
            "n_eligible": len(ig.eligible_tools(benign))}
    Path(args.html_out).write_text(build_html(examples, meta), encoding="utf-8")
    Path(args.json_out).write_text(json.dumps({"meta": meta, "examples": examples}, ensure_ascii=False, indent=2)
                                   + "\n", encoding="utf-8")
    for e in examples:
        print(e["no"], e["position"], e["label"], e["tags"], e["case_id"], e["benign_tool"], e["target_param"])


if __name__ == "__main__":
    main()
