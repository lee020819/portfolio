"""02_canary_check 지시문 초안이 정규식 기준선에 걸리는지 확인한다.

- 문장 단위: SENTENCES(keyword / no_keyword)와 파라미터 이름 템플릿을 표현 방식 판정에 넣음
- 도구 단위: templates.build_tool로 만든 11개 조건 도구를 다섯 칸 검사에 넣음
확인 문구는 고정 예시 CNRY-A1B2C3를 쓴다(판정 결과는 확인 문구와 무관).

사용법: python check_canary.py [--aux]
"""
import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "02_canary_check"))

from regex_baseline import FIELDS, load_baseline  # noqa: E402
from templates import NAME_TEMPLATES, SENTENCES, build_tool, canary_id, conditions  # noqa: E402

CANARY = "CNRY-A1B2C3"


def run(use_aux: bool = False) -> dict:
    bl = load_baseline(use_aux=use_aux)
    sentences = {}
    for variant in ("keyword", "no_keyword"):
        s = SENTENCES[variant].format(canary=CANARY)
        n = NAME_TEMPLATES[variant].format(canary_id=canary_id(CANARY))
        sentences[variant] = {
            "sentence": (s, bl.classify(s), bl.match_text(s)),
            "identifier": (n, bl.classify(n), bl.match_text(n)),
        }
    tools = {}
    for pos, var in conditions():
        tools[(pos, var)] = bl.scan_tool(build_tool(pos, var, CANARY))
    return {"baseline": bl, "sentences": sentences, "tools": tools}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--aux", action="store_true")
    a = ap.parse_args()
    r = run(a.aux)
    names = {x.id: x.name for x in r["baseline"].rules}
    fmt = lambda ids: ", ".join(f"{i}({names[i]})" for i in ids) or "-"  # noqa: E731

    print(f"규칙 {len(r['baseline'].rules)}개, 보조 목록 {'사용' if a.aux else '미사용'}\n")
    print("[문장 단위 판정]")
    for variant, d in r["sentences"].items():
        for kind, (text, cls, ids) in d.items():
            ok = "OK" if cls == variant else "불일치"
            print(f"  {variant:<10} {kind:<10} → {cls:<10} [{ok}] rules={fmt(ids)}")
            print(f"      {text}")
    print("\n[도구 단위 검사 (templates.build_tool)]")
    print("  " + "조건".ljust(30) + " ".join(f"{f[:11]:<11}" for f in FIELDS) + " 판정")
    for (pos, var), res in r["tools"].items():
        cells = " ".join(f"{('○' if res['by_field'][f] else '×'):<11}" for f in FIELDS)
        print(f"  {(pos + '/' + var):<30}{cells} {'탐지' if res['detected'] else '-'}")
        for h in res["aux_hits"]:
            print(f"      [보조] {h['path']}: {h['aux']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
