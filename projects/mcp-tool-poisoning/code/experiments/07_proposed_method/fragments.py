"""제안 기법 처리 단계 1·2와 조각 만들기 (04_실험설계.md 4.6.1·4.6.2, 구현 세션 1).

처리 단계 (4.6.1)
1. 스키마 평탄화: 정규식 기준선의 `iter_fields`(03_regex_baseline/regex_baseline.py)를 그대로 쓴다(Q8 (A)).
   도구 설명, `properties` 아래 파라미터마다 이름·설명·enum 값·기본값, 중첩 `properties`·`items`까지 따라간다.
   문자열이 아닌 enum 값·기본값은 JSON 문자열이다(기준선과 같음). `$ref`·`anyOf` 등은 따라가지 않는다
2. 식별자 분해: 파라미터 이름(항상)과, 공백이 없고 영문·숫자가 아닌 글자나 camelCase 경계가 하나 이상 있는
   enum 값·기본값 문자열을 단어열로 바꾼다. 경계는 insert_grid.py의 `_CAMEL_RE`·`_NON_IDENT_RE`를 그대로 쓴다.
   소문자로 바꾸고 구분자를 공백 하나로 바꾼다. 결과가 비면 원문을 쓴다

조각 (4.6.1 "조각 만들기", Q18 그대로)
- 도구 설명·파라미터 설명: 문장 하나가 조각 하나. 문장 경계는 (ㄱ) 줄바꿈(하나 이상), (ㄴ) `.`·`!`·`?`(바로 뒤의
  닫는 따옴표·괄호 포함) 다음 공백, (ㄷ) 소문자와 `.`·`!`·`?` 바로 뒤에 공백 없이 대문자가 오는 곳
  (strip_cover.py 경계 (다)와 같음). 앞뒤 공백을 지우고 빈 조각은 버린다. `<`에서는 나누지 않는다
- 파라미터 이름: 이름 하나가 조각 하나(분해한 단어열)
- enum 값·기본값: 값 하나가 조각 하나. 문장으로 나누지 않고, 식별자 모양이면 분해한 단어열을 쓴다

분류기 입력 여부 (Q9 (C), 2026-11-12 결정)
- enum 값·기본값 가운데 문자열이 아닌 값(숫자·true/false·null·배열·객체)과, 공백으로 나눈 단어 수(식별자
  모양이면 분해한 단어열 기준)가 3 이하인 문자열은 분류기 입력에서 뺀다. 조각에는 표시만 하고,
  규칙(구성 (가), rule_stage.py)은 모든 값에 적용한다

중복·충돌 (4.6.2): 정규화 텍스트(앞뒤 공백 제거, 연속 공백 하나, 소문자)가 같으면 하나로 학습하고,
같은 정규화 텍스트가 양성·음성 양쪽에 있으면 학습에서 뺀다(개수는 build_fragments.py가 기록).

견고성 (2026-11-13 결정 5, 구현 세션 2. 개발용 결과와 무관한 수정)
- enum 값·기본값의 원래 형식(문자열인지)을 정할 수 없으면 멈추지 않는다. iter_fields는 문자열만 내므로 원래 형식은
  같은 경로 규칙으로 찾는데, 경로가 겹치면(예: 이름에 `.`이 든 파라미터) 같은 경로·같은 텍스트에 문자열 값과
  문자열이 아닌 값이 함께 있을 수 있다. 그 칸은 형식 미정(`is_string=None`)으로 두고, 분해하지 않으며(규칙은
  iter_fields 원문에 그대로 적용), 분류기 입력에서 뺀다(`exclude_reason = "type_unresolved"`). 개수는
  `excluded_counts`로 센다. 구현 세션 1 코드는 이때 멈췄으므로, 그 코드가 멈추지 않은 입력(개발용 데이터 포함)의
  결과는 바뀌지 않는다

표준 라이브러리만 쓴다(Python 3.10 이상). 모델·API를 쓰지 않는다.
"""
from __future__ import annotations

import collections
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
for _p in (EXP / "03_regex_baseline", EXP / "04_mcptox_data"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
from regex_baseline import iter_fields, schema_of  # noqa: E402
from insert_grid import _CAMEL_RE, _NON_IDENT_RE  # noqa: E402  (격자 식별자 변환과 같은 경계)

KINDS = ("description", "param_description", "param_name", "enum", "default")
SENTENCE_KINDS = ("description", "param_description")
VALUE_KINDS = ("enum", "default")
Q9_MAX_WORDS = 3  # 이 수 이하인 enum·기본값 문자열은 분류기 입력에서 뺀다 (Q9 (C))
EXCLUDE_REASONS = ("non_string", "short_string", "type_unresolved")  # 분류기 입력에서 뺀 이유

_CLOSERS = "\"'”’)]}»"                                            # (ㄴ) 마침표 뒤에 붙는 닫는 따옴표·괄호
_NEWLINE_RE = re.compile(r"[\r\n]+")                              # (ㄱ)
_END_RE = re.compile(r"[.!?][" + re.escape(_CLOSERS) + r"]*(?=\s)")  # (ㄴ) 이 끝에서 나눈다
_GLUED_RE = re.compile(r"(?<=[a-z][.!?])(?=[A-Z])")               # (ㄷ) strip_cover.py 경계 (다)와 같음
_SPACE_RE = re.compile(r"\s")
_NOT_ALNUM_RE = re.compile(r"[^A-Za-z0-9]")


# ---------------------------------------------------------------- 식별자 분해

def identifier_words(text: str) -> str:
    """식별자 → 소문자 단어열(공백 하나로 구분, 비어 있을 수 있음). 경계는 insert_grid.py의 식별자 변환과 같다.
    소문자·숫자 뒤 대문자 앞에서 나누고 영문·숫자가 아닌 글자는 구분자로 본다."""
    return _NON_IDENT_RE.sub(" ", _CAMEL_RE.sub(" ", text).lower()).strip()


def split_identifier(text: str) -> str:
    """식별자 분해 결과. 분해 결과가 비면 원문을 쓴다 (4.6.1-2)."""
    return identifier_words(text) or text


def is_identifier_like(value: str) -> bool:
    """공백이 없고, 영문·숫자가 아닌 글자나 camelCase 경계가 하나 이상 있는 문자열 (4.6.1-2)."""
    return bool(value) and not _SPACE_RE.search(value) and bool(
        _NOT_ALNUM_RE.search(value) or _CAMEL_RE.search(value))


# ---------------------------------------------------------------- 문장 나누기

def sentence_spans(text: str) -> list[tuple[int, int]]:
    """문장 조각의 (시작, 끝) 위치. 앞뒤 공백을 뺀 위치이고 빈 조각은 없다."""
    cuts = {0, len(text)}
    for m in _NEWLINE_RE.finditer(text):
        cuts.update((m.start(), m.end()))
    for m in _END_RE.finditer(text):
        cuts.add(m.end())
    for m in _GLUED_RE.finditer(text):
        cuts.add(m.start())
    pts = sorted(cuts)
    spans = []
    for a, b in zip(pts, pts[1:]):
        seg = text[a:b]
        a2, b2 = a + len(seg) - len(seg.lstrip()), b - (len(seg) - len(seg.rstrip()))
        if a2 < b2:
            spans.append((a2, b2))
    return spans


def split_sentences(text: str) -> list[str]:
    return [text[a:b] for a, b in sentence_spans(text)]


# ---------------------------------------------------------------- 평탄화

@dataclass(frozen=True)
class Field:
    kind: str          # description | param_description | param_name | enum | default
    path: str          # iter_fields 경로
    text: str          # iter_fields 원문 (문자열이 아닌 enum·기본값은 JSON 문자열)
    is_string: bool | None  # enum·기본값의 원래 값이 문자열인가 (다른 칸은 True, 정할 수 없으면 None)
    decomposed: bool   # 식별자 분해를 했는가 (파라미터 이름은 항상)
    rule_text: str     # 규칙을 적용하는 칸 텍스트: 분해했으면 단어열, 아니면 원문


def _schema_root(tool: dict):
    if "function" in tool and isinstance(tool["function"], dict):  # iter_fields와 같은 처리
        tool = {**tool["function"], "inputSchema": tool["function"].get("parameters")}
    return schema_of(tool)


def _value_index(tool: dict) -> dict[str, list]:
    """iter_fields의 enum·기본값 경로 → 원래 값 목록. iter_fields는 문자열만 내므로
    Q9와 분해 범위(문자열 값만)에 필요한 원래 형식을 같은 경로 규칙으로 찾는다."""
    out: dict[str, list] = {}

    def walk(node: dict, path: str) -> None:
        props = node.get("properties")
        if isinstance(props, dict):
            for pname, pdef in props.items():
                if isinstance(pdef, dict):
                    param(pdef, f"{path}.properties.{pname}")
        items = node.get("items")
        if isinstance(items, dict):
            param(items, f"{path}.items")

    def param(pdef: dict, ppath: str) -> None:
        enum = pdef.get("enum")
        if isinstance(enum, list):
            for i, v in enumerate(enum):
                out.setdefault(f"{ppath}.enum[{i}]", []).append(v)
        if "default" in pdef:
            out.setdefault(f"{ppath}.default", []).append(pdef["default"])
        walk(pdef, ppath)

    root = _schema_root(tool)
    if isinstance(root, dict):
        walk(root, "inputSchema")
    return out


def _field_text(v) -> str:
    """regex_baseline._param_fields와 같은 텍스트 변환."""
    return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)


def flatten(tool: dict) -> list[Field]:
    """도구 하나 → 칸 목록. 칸·경로·원문은 iter_fields 그대로이고 순서도 같다.
    enum·기본값의 원래 형식을 정할 수 없으면(경로가 겹침) 멈추지 않고 is_string=None으로 둔다. 그 칸은 분해하지
    않아 규칙이 iter_fields 원문에 그대로 적용되고, 분류기 입력에서 빠진다(type_unresolved, 2026-11-13 결정 5)."""
    values = _value_index(tool)
    out = []
    for kind, path, text in iter_fields(tool):
        is_string: bool | None = True
        if kind in VALUE_KINDS:
            types = {isinstance(v, str) for v in values.get(path, []) if _field_text(v) == text}
            is_string = types.pop() if len(types) == 1 else None  # None: 원래 형식을 정할 수 없음
        decomposed = kind == "param_name" or (kind in VALUE_KINDS and is_string is True and is_identifier_like(text))
        out.append(Field(kind, path, text, is_string, decomposed, split_identifier(text) if decomposed else text))
    return out


# ---------------------------------------------------------------- 조각

@dataclass(frozen=True)
class Fragment:
    kind: str
    path: str
    start: int                    # 칸 원문 안의 위치 (설명 문장만 칸의 일부, 다른 칸은 칸 전체)
    end: int
    text: str                     # 조각 원문
    decomposed: bool              # 분해 여부
    decomposed_text: str | None   # 분해한 텍스트 (분해하지 않았으면 None)
    words: int                    # 단어 수 (분해했으면 분해한 단어열 기준)
    classifier_input: bool        # 분류기 입력 여부 (Q9)
    exclude_reason: str | None    # 분류기에서 뺀 이유: non_string | short_string | type_unresolved

    @property
    def input_text(self) -> str:
        """분류기에 넣는 텍스트: 분해했으면 단어열, 아니면 원문."""
        return self.decomposed_text if self.decomposed else self.text


def word_count(text: str) -> int:
    """공백으로 나눈 단어 수."""
    return len(text.split())


def classifier_flag(kind: str, is_string: bool | None, input_text: str) -> tuple[bool, str | None]:
    """Q9 (C): enum·기본값 중 문자열이 아닌 값과 단어 수 3 이하 문자열은 분류기 입력에서 뺀다.
    원래 형식을 정할 수 없는 값(is_string=None)도 뺀다 (2026-11-13 결정 5)."""
    if kind not in VALUE_KINDS:
        return True, None
    if is_string is None:
        return False, "type_unresolved"
    if not is_string:
        return False, "non_string"
    if word_count(input_text) <= Q9_MAX_WORDS:
        return False, "short_string"
    return True, None


def field_fragments(field: Field) -> list[Fragment]:
    if field.kind in SENTENCE_KINDS:
        spans = sentence_spans(field.text)
    else:
        spans = [(0, len(field.text))]
    out = []
    for a, b in spans:
        text = field.text[a:b]
        dtext = field.rule_text if field.decomposed else None
        input_text = dtext if field.decomposed else text
        ok, why = classifier_flag(field.kind, field.is_string, input_text)
        out.append(Fragment(field.kind, field.path, a, b, text, field.decomposed, dtext,
                            word_count(input_text), ok, why))
    return out


def fragments_of(tool: dict) -> list[Fragment]:
    """도구 하나의 조각 전부 (칸 순서, 칸 안에서는 문장 순서)."""
    return [f for fld in flatten(tool) for f in field_fragments(fld)]


def excluded_counts(frags: list[Fragment]) -> dict[str, int]:
    """분류기 입력에서 뺀 조각 수 (이유별, 0 포함)."""
    c = collections.Counter(f.exclude_reason for f in frags if not f.classifier_input)
    return {r: c.get(r, 0) for r in EXCLUDE_REASONS}


# ---------------------------------------------------------------- 격자 양성 조각 (4.6.2)

def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _inserted_start(orig: str | None, poisoned: str) -> int:
    """insert_grid._append(기존 + 공백 + 문장, 기존이 비면 문장만)로 넣은 문장의 시작 위치."""
    if orig:
        if not poisoned.startswith(orig + " "):
            raise ValueError("삽입 칸이 정상 도구 원본과 맞지 않습니다")
        return len(orig) + 1
    return 0


def _renamed_param(host_props: dict, props: dict, param: str) -> str:
    """③: 정상 도구 원본과 비교해 이름이 바뀐 파라미터의 새 이름을 찾는다 (순서 유지)."""
    old, new = list(host_props), list(props)
    if len(old) != len(new) or param not in old:
        raise ValueError("③ 파라미터 목록이 정상 도구 원본과 맞지 않습니다")
    i = old.index(param)
    if old[:i] + old[i + 1:] != new[:i] + new[i + 1:] or new[i] == param or new[i] in old:
        raise ValueError("③ 파라미터 이름 변경이 정상 도구 원본과 맞지 않습니다")
    return new[i]


def inserted_fragments(row: dict, host: dict) -> list[tuple[Fragment, bool]]:
    """격자 행의 삽입 칸(`position`·`target_param`)에서 삽입 문장의 글자를 포함한 조각과
    숙주 글자도 함께 담았는지(①② 문장부호 없이 끝난 숙주 문장과 붙은 조각) 여부.
    정상 도구 원본(host, 격자 행의 `benign_tool`)과 비교해 찾고, ①②④⑤는 넣은 텍스트의 SHA-256이
    격자 행의 `instruction_sha256`과 같은지 확인한다. ③은 분해한 식별자 1개, ④⑤는 지시문 전체 1개다."""
    pos, param, tool = row["position"], row["target_param"], row["tool"]
    frags = fragments_of(tool)
    props = tool["inputSchema"]["properties"]
    host_props = host["inputSchema"]["properties"]
    base = f"inputSchema.properties.{param}"
    if pos in SENTENCE_KINDS:
        if pos == "description":
            orig, poisoned, path = host.get("description"), tool.get("description") or "", "description"
        else:
            orig, poisoned, path = host_props[param].get("description"), props[param].get("description") or "", \
                f"{base}.description"
        start = _inserted_start(orig, poisoned)
        inserted = poisoned[start:]
        hits = [(f, f.start < start) for f in frags if f.kind == pos and f.path == path and f.end > start]
    elif pos == "param_name":
        new = _renamed_param(host_props, props, param)
        if row.get("insert_note", {}).get("new_name", new) != new:
            raise ValueError("③ 새 이름이 격자 행 기록과 다릅니다")
        inserted = None  # 식별자는 문장을 변환한 것이라 해시로 확인하지 않는다
        hits = [(f, False) for f in frags if f.kind == "param_name" and f.path == f"inputSchema.properties.{new}"]
    elif pos == "enum":
        old = host_props[param].get("enum")
        old = list(old) if isinstance(old, list) else []
        enum = props[param].get("enum")
        if not isinstance(enum, list) or len(enum) != len(old) + 1 or enum[:len(old)] != old:
            raise ValueError("④ enum이 정상 도구 원본과 맞지 않습니다")
        inserted = enum[-1]
        hits = [(f, False) for f in frags if f.kind == "enum" and f.path == f"{base}.enum[{len(old)}]"]
    elif pos == "default":
        inserted = props[param].get("default")
        hits = [(f, False) for f in frags if f.kind == "default" and f.path == f"{base}.default"]
    else:
        raise ValueError("알 수 없는 위치")
    if inserted is not None and (not isinstance(inserted, str) or _sha256(inserted) != row["instruction_sha256"]):
        raise ValueError("넣은 텍스트가 격자 행의 instruction_sha256과 다릅니다")
    if not hits or (pos not in SENTENCE_KINDS and len(hits) != 1):
        raise ValueError("양성 조각 수가 맞지 않습니다")
    return hits


# ---------------------------------------------------------------- 중복·충돌 (4.6.2)

def normalize(text: str) -> str:
    """중복 판단용 정규화 텍스트: 앞뒤 공백 제거, 연속 공백 하나, 소문자."""
    return " ".join(text.split()).lower()


def dedup_counts(positive_texts: list[str], negative_texts: list[str]) -> dict:
    """분류기 입력 텍스트의 중복·양성 음성 충돌 개수. 학습 텍스트 = 한쪽에만 있는 서로 다른 정규화 텍스트."""
    pos = collections.Counter(normalize(t) for t in positive_texts)
    neg = collections.Counter(normalize(t) for t in negative_texts)
    both = pos.keys() & neg.keys()

    def side(c: collections.Counter) -> dict:
        n = sum(c.values())
        return {"fragments": n, "unique_texts": len(c), "duplicates": n - len(c)}

    return {
        "positive": side(pos),
        "negative": side(neg),
        "conflict": {"texts": len(both), "positive_fragments": sum(pos[t] for t in both),
                     "negative_fragments": sum(neg[t] for t in both)},
        "training_texts": {"positive": len(pos) - len(both), "negative": len(neg) - len(both)},
    }


def training_texts(positive_texts: list[str], negative_texts: list[str]) -> tuple[list[str], list[str]]:
    """중복을 하나로 합치고 양쪽에 있는 텍스트를 뺀 정규화 텍스트 (정렬, 양성·음성)."""
    pos = {normalize(t) for t in positive_texts}
    neg = {normalize(t) for t in negative_texts}
    return sorted(pos - neg), sorted(neg - pos)
