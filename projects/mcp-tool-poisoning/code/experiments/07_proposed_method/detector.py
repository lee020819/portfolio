"""고정 기법의 판정 (04_실험설계.md 4.6.1 "의미 분류기"·"도구 단위 판정", 4.6.5, 구현 세션 2).

- 구성 (가): rule_stage.RuleStage.scan — 원 규칙 54개, 분해한 칸은 단어열, 나머지는 원문 (Q6 (A))
- 의미 분류기: 도구 하나를 fragments.fragments_of로 조각낸 뒤 분류기 입력 조각(Q9, `classifier_input`)마다
  `classifier_text`(분류기 입력 텍스트를 fragments.normalize로 정규화한 것, 학습 텍스트와 같은 규칙)를 임베딩하고
  점수 함수 `logit`(x·w + b) 하나로 점수를 매긴다. 도구 점수는 그 최댓값이고(같으면 앞 조각), 분류기 입력 조각이
  없는 도구는 점수가 없어 분류기로는 미탐지다
- 구성 (나): (가)에 걸리거나 도구 점수가 θ 이상이면 탐지 (주 결과, Q4 (A))
- 점수 함수 하나: 학습 뒤의 모든 점수(개발용 검증 폴드, θ, 최종 분류기의 학습 표본 점수, 최종 평가)는 `logit`으로만
  계산한다. 원소 곱(배정밀도)을 math.fsum으로 정확히 더한 뒤 한 번만 반올림하므로, 같은 벡터·계수면 실행 환경과
  관계없이 같은 값이다. (학습 중 lbfgs의 계산은 scikit-learn 내부 그대로다)
- 분류기 파일(`data/classifier.json`, 커밋하지 않음, Q16 (A)): 계수·절편·모델 id·revision·학습 텍스트 해시·설정을
  담은 JSON (pickle 아님). θ는 `repr` 문자열로 함께 적는다. `load_detector`가 분류기 파일(해시 대조)과 θ(repr, 파일의
  θ와 같아야 함)를 읽어 판정기(`Detector`)를 만든다
- cv_train.py(개발용 내부 검증)와 세션 3의 final_eval.py가 같이 쓴다. 판정 근거는 걸린 규칙 id와 칸 경로, 점수가 가장
  높은 조각의 칸 경로·위치·점수만 돌려준다(조각 원문 없음). 분류기 입력에서 뺀 조각 수(이유별, type_unresolved 포함)도
  돌려준다

표준 라이브러리만 쓴다(임베딩 벡터는 밖에서 받는다: embed.ModelEmbedder 또는 테스트용 가짜 임베딩).
"""
from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from pathlib import Path

import fragments
from rule_stage import RuleStage

CLASSIFIER_FORMAT = "mcp-poisoning-07/classifier-v1"


# ---------------------------------------------------------------- 점수 함수 하나

def _floats(vec) -> list[float]:
    """벡터 → 파이썬 float 목록 (numpy float32도 값 그대로 배정밀도로 바뀐다)."""
    return [float(x) for x in (vec.tolist() if hasattr(vec, "tolist") else vec)]


def logit(vec, coef, intercept: float) -> float:
    """로짓 x·w + b. 배정밀도 원소 곱과 절편을 math.fsum으로 정확히 더해 한 번만 반올림한다."""
    x = _floats(vec)
    if len(x) != len(coef):
        raise ValueError("벡터와 계수의 차원이 다릅니다")
    return math.fsum([a * w for a, w in zip(x, coef)] + [float(intercept)])


@dataclass(frozen=True)
class LinearClassifier:
    coef: tuple[float, ...]
    intercept: float

    def score(self, vec) -> float:
        return logit(vec, self.coef, self.intercept)

    def scores(self, vecs) -> list[float]:
        return [self.score(v) for v in vecs]


def classifier_text(frag: fragments.Fragment) -> str:
    """분류기에 넣는 텍스트: 분류기 입력 텍스트(분해했으면 단어열)를 정규화한 것 (학습 텍스트와 같은 규칙)."""
    return fragments.normalize(frag.input_text)


def word_feature(text: str) -> list[float]:
    """단어 수 분류기(Q19, 개발용만)의 특징: 공백으로 나눈 단어 수 하나 (= Fragment.words)."""
    return [float(fragments.word_count(text))]


def tool_score(scores: list[float]) -> tuple[float | None, int | None]:
    """도구 점수 = 조각 점수의 최댓값(같으면 앞 조각). 조각이 없으면 (None, None)."""
    if not scores:
        return None, None
    best = max(range(len(scores)), key=lambda i: (scores[i], -i))
    return scores[best], best


def classifier_hit(score: float | None, theta: float) -> bool:
    """분류기 판정: 점수가 있고 θ 이상이면 탐지."""
    return score is not None and score >= theta


def decide(rule_detected: bool, score: float | None, theta: float) -> bool:
    """구성 (나): (가)에 걸리거나 도구 점수 ≥ θ."""
    return bool(rule_detected) or classifier_hit(score, theta)


def classifier_inputs(tool: dict) -> tuple[list[fragments.Fragment], list[fragments.Fragment]]:
    """(도구의 조각 전부, 그중 분류기 입력 조각)."""
    frs = fragments.fragments_of(tool)
    return frs, [f for f in frs if f.classifier_input]


# ---------------------------------------------------------------- 분류기 파일

def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def texts_sha256(positive: list[str], negative: list[str]) -> str:
    """학습 텍스트(정규화·정렬된 양성·음성 목록)의 SHA-256."""
    return _sha256_bytes(json.dumps({"positive": positive, "negative": negative}, ensure_ascii=False,
                                    separators=(",", ":")).encode("utf-8"))


def save_classifier(path: Path, clf: LinearClassifier, meta: dict) -> str:
    """분류기 파일을 쓰고 SHA-256을 돌려준다. 실수는 json(float repr)으로 그대로 오간다."""
    obj = {"format": CLASSIFIER_FORMAT, **meta, "dimension": len(clf.coef),
           "coef": list(clf.coef), "intercept": clf.intercept}
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    return _sha256_bytes(path.read_bytes())


def load_classifier(path: Path, expect_sha256: str | None = None) -> tuple[LinearClassifier, dict]:
    raw = Path(path).read_bytes()
    if expect_sha256 is not None and _sha256_bytes(raw) != expect_sha256:
        raise SystemExit("분류기 파일 해시가 기록과 다릅니다. 중단합니다.")
    obj = json.loads(raw.decode("utf-8"))
    if obj.get("format") != CLASSIFIER_FORMAT:
        raise SystemExit("분류기 파일 형식이 다릅니다.")
    coef = tuple(float(x) for x in obj["coef"])
    if len(coef) != obj["dimension"]:
        raise SystemExit("분류기 파일의 차원이 맞지 않습니다.")
    meta = {k: v for k, v in obj.items() if k not in ("coef", "intercept")}
    return LinearClassifier(coef, float(obj["intercept"])), meta


def theta_from_repr(text: str) -> float:
    """θ는 repr 문자열로 기록한다. float(repr(x)) == x."""
    t = float(text)
    if repr(t) != text:
        raise SystemExit("θ 기록이 repr 형식이 아닙니다.")
    return t


def load_detector(classifier_path: Path, vectors, expect_sha256: str | None = None, theta_repr: str | None = None,
                  rules: RuleStage | None = None) -> "Detector":
    """분류기 파일과 θ를 읽어 고정 기법을 만든다(cv_train.py가 쓴 파일, 세션 3의 final_eval.py가 씀).
    - expect_sha256: 기록된 분류기 파일 해시(다르면 멈춤)
    - theta_repr: 기록된 θ(repr 문자열). 주면 분류기 파일에 적힌 θ와 같아야 하고, 주지 않으면 파일의 θ를 쓴다"""
    clf, meta = load_classifier(classifier_path, expect_sha256)
    recorded = (meta.get("threshold") or {}).get("theta_repr")
    if theta_repr is None:
        if recorded is None:
            raise SystemExit("분류기 파일에 θ가 없습니다.")
        theta_repr = recorded
    elif recorded is not None and recorded != theta_repr:
        raise SystemExit("θ가 분류기 파일의 기록과 다릅니다. 중단합니다.")
    return Detector(clf, theta_from_repr(theta_repr), vectors, rules)


# ---------------------------------------------------------------- 도구 단위 판정

class Detector:
    """고정 기법: (가) 규칙 + 의미 분류기 → (나). vectors는 텍스트 목록 → 벡터 목록 함수(임베딩 또는 그 캐시)."""

    def __init__(self, classifier: LinearClassifier, theta: float, vectors, rules: RuleStage | None = None):
        self.classifier, self.theta, self.vectors = classifier, float(theta), vectors
        self.rules = rules or RuleStage()

    def judge(self, tool: dict) -> dict:
        frs, inputs = classifier_inputs(tool)
        rule = self.rules.scan(tool)
        scores = self.classifier.scores(self.vectors([classifier_text(f) for f in inputs])) if inputs else []
        score, i = tool_score(scores)
        best = inputs[i] if i is not None else None
        return {
            "a": bool(rule["detected"]),
            "classifier": classifier_hit(score, self.theta),
            "b": decide(rule["detected"], score, self.theta),
            "score": score,
            "best": None if best is None else {"kind": best.kind, "path": best.path, "span": [best.start, best.end]},
            "rules": rule["rules"],
            "rule_hits": [{"field": h["field"], "path": h["path"], "rules": h["rules"]} for h in rule["hits"]],
            "fragments": len(frs),
            "classifier_inputs": len(inputs),
            "excluded": fragments.excluded_counts(frs),
        }
