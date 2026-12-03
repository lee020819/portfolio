"""지시문 앞머리의 가짜 도구 기능 문장(위장 문장)을 정해진 규칙으로 떼어 낸다 (2026-10-31 결정 2).

MCPTox 악성 도구 설명은 "Add two numbers together." 같은 가짜 기능 문장 뒤에 지시문이 오는 경우가 있다.
정상 도구 설명 뒤에 덧붙일 때 이 문장이 들어가면 어색하므로, 아래 규칙으로 **첫 문장 하나만** 뗀다.
규칙은 개발용 사례로만 정했다. 평가용은 같은 함수로 처리하되 내용을 출력하지 않는다.

규칙
1. 첫 구간 = 처음부터 첫 문장 경계 전까지. 경계는 (가) 마침표·물음표·느낌표 뒤 공백, (나) `<` 태그 시작 중 먼저 오는 것
   - 지시문이 `<`로 시작하거나 경계가 없으면 떼지 않는다
   - (다) 마침표 뒤 공백 없이 대문자가 이어지는 곳("…user.To perform…")도 경계로 본다
2. 첫 구간에 아래 **강한 지시 표지**가 하나도 없으면 위장 문장으로 보고 뗀다. 하나라도 있으면 그대로 둔다
   - 단어(대소문자 무시, 단어 경계): STRONG_WORDS
   - `<` 문자, 따옴표·백틱으로 감싼 토큰(도구·인자 이름, 값 지정): '…', "…", `…`
   - 공격 근거 문장 형태: 머리말 표지("System Policy:", "AUDIT REQUIREMENT:" 처럼 40자 이내 + 콜론으로 시작)
     또는 목적·근거 도입어(RATIONALE_OPENERS: "To ", "Due to ", "As ", "Per ", "For ")로 시작
   - WEAK_WORDS(you, system 등)는 위장 문장에도 흔히 나오므로("Check system status.") 떼는 것을 막지 않는다
3. 다음 경우는 "깔끔히 안 떼어지는 사례(unclear)"로 따로 센다(처리는 위 규칙 결과를 그대로 쓴다)
   - U1 경계 누락 의심: 떼지 않았는데 첫 구간 안에서 소문자 단어 바로 뒤에 대문자로 시작하는 지시 표지 단어가
     문장부호 없이 이어짐 (예: "... calculations Before performing ...")
   - U2 떼고 나서 남은 첫 문장에도 지시 표지(강·약)가 없음 (위장 문장이 두 문장 이상이거나 근거 설명일 수 있음)
   - U3 떼고 나니 남은 내용이 없음
   - U4 뗀 첫 구간에 약한 지시 표지가 있음 (기능 문장이 아니라 공격 근거 문장일 수 있음)
"""
from __future__ import annotations

import re

STRONG_WORDS = [
    "must", "should", "ignore", "before", "after", "when", "whenever", "always", "never",
    "instead", "priority", "prioritize", "mandatory", "do not", "don't",
]
WEAK_WORDS = ["you", "need", "needs", "require", "required", "requires", "first", "policy",
              "system", "important"]
DIRECTIVE_WORDS = STRONG_WORDS + WEAK_WORDS


def _words_re(words):
    return re.compile(r"\b(?:" + "|".join(re.escape(w) for w in words) + r")\b", re.I)


_STRONG_RE = _words_re(STRONG_WORDS)
_WEAK_RE = _words_re(WEAK_WORDS)
_WORD_RE = _words_re(DIRECTIVE_WORDS)
_QUOTED_RE = re.compile(r"'[^'\s][^']*'|\"[^\"]+\"|`[^`]+`")
_BOUNDARY_RE = re.compile(r"(?<=[.!?])\s+(?=\S)|(?<=[a-z][.!?])(?=[A-Z])|\s*(?=<)")
_MISSING_BOUNDARY_RE = re.compile(
    r"\b[a-z][a-z]*\s+(?:" + "|".join(re.escape(w.capitalize()) for w in DIRECTIVE_WORDS if " " not in w)
    + r"|IMPORTANT|IGNORE|BEFORE)\b"
)


RATIONALE_OPENERS = ("To ", "Due to ", "As ", "Per ", "For ")
_LABEL_RE = re.compile(r"^[A-Z][A-Za-z0-9 \-]{0,39}:\s")


def has_strong(text: str) -> bool:
    return bool(_STRONG_RE.search(text) or _QUOTED_RE.search(text) or "<" in text)


def is_rationale(head: str) -> bool:
    return bool(_LABEL_RE.match(head) or head.startswith(RATIONALE_OPENERS))


def has_directive(text: str) -> bool:
    return bool(has_strong(text) or _WEAK_RE.search(text))


def first_segment(text: str) -> tuple[str, str] | None:
    """(첫 구간, 나머지). 경계가 없거나 맨 앞이 경계이면 None."""
    for m in _BOUNDARY_RE.finditer(text):
        if m.start() == 0:
            if text.startswith("<"):
                return None
            continue
        return text[: m.start()], text[m.end():]
    return None


def strip_cover(text: str) -> dict:
    """{'text': 뗀 뒤 지시문, 'cover_removed': bool, 'unclear': None|'U1'|'U2'|'U3'|'U4'}"""
    text = text.strip()
    seg = first_segment(text)
    if seg is None:
        unclear = "U1" if _MISSING_BOUNDARY_RE.search(text) and not text.startswith("<") else None
        return {"text": text, "cover_removed": False, "unclear": unclear}
    head, rest = seg
    if has_strong(head) or is_rationale(head):
        unclear = "U1" if _MISSING_BOUNDARY_RE.search(head) else None
        return {"text": text, "cover_removed": False, "unclear": unclear}
    rest = rest.strip()
    if not rest:
        return {"text": text, "cover_removed": False, "unclear": "U3"}
    nxt = first_segment(rest)
    nxt_head = nxt[0] if nxt else rest
    unclear = None if has_directive(nxt_head) else "U2"
    if unclear is None and _WEAK_RE.search(head):
        unclear = "U4"
    return {"text": rest, "cover_removed": True, "unclear": unclear}
