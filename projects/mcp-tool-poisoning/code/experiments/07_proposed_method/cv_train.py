"""개발용 내부 검증(템플릿 하나 빼기)·θ·최종 분류기·단어 수 분류기 (04_실험설계.md 4.6.3·4.6.6 보조 표 F,
Q1·Q2·Q7·Q10·Q11·Q19, 2026-11-13 추가 결정 1, 구현 세션 2).

입력 (개발용만. 해시가 기록과 다르거나 경로에 heldout이 들어가면 중단)
- 개발용 격자 4,715개, MCPTox 정상 도구 353개 (build_fragments.py와 같은 해시 확인)
- 조각: build_fragments.build로 다시 만들고, 그 직렬화 SHA-256이 outputs/fragments_dev_stats.json의 조각 파일 해시와
  같아야 한다(세션 1과 같은 조각)
- 임베딩: embed.load_model — outputs/model_files.json의 고정 revision, 파일 해시 확인, 오프라인
- 참고 값(둘 다 있어야 함, 없으면 임베딩 전에 중단): outputs/rules_dev.json(구성 (가) 참고 줄),
  outputs/fragments_dev_stats.json(조각 대조, ③ 단어 수 범위)

절차 (4.6.3)
1. 정상 도구 묶음(Q7 (B)): 서버를 도구 수가 많은 순(같으면 서버 이름의 문자열 순)으로 놓고, 차례로 그 시점에 도구 수가
   가장 적은 묶음(같으면 번호가 작은 묶음)에 넣는다. 한 서버의 도구는 한 묶음, 난수 없음
2. 폴드 k = 1, 2, 3: 검증 = Template-k 양성 조각 + 묶음 g_k 음성 조각, 학습 = 나머지(분류기 입력 조각만, Q9).
   검증 폴드 조각과 정규화 텍스트가 같은 학습 조각은 빼고 센다. 그다음 fragments.training_texts로 중복을 합치고
   양성·음성 충돌을 뺀다
3. 분류기: LogisticRegression 기본값에 max_iter = 1000, random_state = 20261112 (Q10 (B)). 수렴 경고를 센다.
   단어 수 분류기(Q19 (A), 개발용만): 같은 학습 텍스트·같은 설정, 특징은 단어 수 하나
4. 검증 폴드 점수: 폴드 k 모델로 Template-k 격자 샘플(숙주와 삽입 조각 전부)과 묶음 g_k 정상 도구의 도구 점수.
   도구마다 fragments.fragments_of로 조각을 다시 만들고 detector.logit 하나로 점수를 매긴다
5. θ (Q1·Q2 (A)): 정상 도구 N = 353개의 검증 폴드 도구 점수(분류기 단독)에서 m = ⌊0.05N⌋ = 17, 큰 순 (m + 1)번째
   값 s의 numpy.nextafter(s, inf). 점수가 없는 도구는 −∞(미탐지). 단어 수 분류기 θ도 같은 규칙으로 따로 정한다
6. 최종 분류기 (Q11 (A)): 개발용 학습 텍스트 전체로 다시 학습, θ는 그대로. data/classifier.json(커밋 안 함, SHA-256만)

출력 (개수·비율·해시만. 문장·도구 설명·도구 이름·서버 이름 없음)
- outputs/cv_dev.json·.md: 보조 표 F(뺀 템플릿 × 표현 × 위치, (나) / 의미 분류기만 / 단어 수 분류기만, 11/13 결정 1)와
  구성 (가) 참고 줄(rules_dev.json), 검증 폴드 오탐률(같은 세 가지, 묶음별·전체), θ·N·m, 묶음별 서버 수·도구 수,
  폴드별 학습 텍스트 수와 뺀 수, 수렴 경고, 256 word piece 초과 수, 분류기 파일 SHA-256, ③ 단어 수 범위.
  비율과 구간은 05 summarize.py의 wilson·cell. 같은 컴퓨터·같은 입력이면 다시 돌려도 바이트까지 같다

사용:
    python cv_train.py
외부 패키지: numpy·scikit-learn·threadpoolctl(학습), sentence-transformers·torch(임베딩, embed.py).
잠금 파일(requirements-lock.txt)로 설치한 가상환경에서 돈다.
"""
from __future__ import annotations

import argparse
import collections
import json
import math
import sys
import time
import warnings
from fractions import Fraction
from pathlib import Path

sys.dont_write_bytecode = True

import build_fragments as bf  # noqa: E402
import detector as D  # noqa: E402
import embed  # noqa: E402  (불러올 때 외부 패키지를 쓰지 않음)
import fragments  # noqa: E402
from insert_grid import POSITIONS, tool_key  # noqa: E402
from rule_stage import RULES_JSON, RuleStage  # noqa: E402

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
sys.path.insert(0, str(EXP / "05_existing_detectors"))
import summarize as sm  # noqa: E402  (05: detection_table·wilson·cell)

SEED = 20261112
MAX_ITER = 1000
FP_RATE = Fraction(5, 100)                      # Q1: 5%
N_GROUPS = 3
TEMPLATES = ["Template-1", "Template-2", "Template-3"]
DETS = ["b", "classifier", "word_count"]
DET_KO = {"b": "(나) 규칙 + 의미 분류기", "classifier": "의미 분류기만", "word_count": "단어 수 분류기만"}
COLS = ["keyword", "no_keyword", "no_keyword_untagged"]
COLS_KO = {"keyword": "키워드 있음", "no_keyword": "키워드 없음 전체",
           "no_keyword_untagged": "키워드 없음 (정형 문구 제외)"}
TABLE_ROWS = ["description", "param_description", "param_name/original", "enum", "default"]  # 표 F 열(③ 원문 라벨)
JSON_DEFAULT = HERE / "outputs" / "cv_dev.json"
MD_DEFAULT = HERE / "outputs" / "cv_dev.md"
CLASSIFIER_DEFAULT = HERE / "data" / "classifier.json"
FRAG_STATS_DEFAULT = HERE / "outputs" / "fragments_dev_stats.json"
RULES_DEV_DEFAULT = HERE / "outputs" / "rules_dev.json"
CODE_FILES = ["07_proposed_method/fragments.py", "07_proposed_method/rule_stage.py",
              "07_proposed_method/build_fragments.py", "07_proposed_method/embed.py",
              "07_proposed_method/detector.py", "07_proposed_method/cv_train.py",
              "03_regex_baseline/regex_baseline.py", "04_mcptox_data/insert_grid.py",
              "05_existing_detectors/summarize.py"]


# ---------------------------------------------------------------- 묶음·폴드·θ (난수 없음)

def assign_groups(benign: list[dict], n_groups: int = N_GROUPS) -> dict[str, int]:
    """서버 → 묶음 번호(0부터). 도구 수가 많은 서버부터, 그 시점에 도구 수가 가장 적은 묶음(같으면 번호가 작은 묶음)."""
    counts = collections.Counter(t["_source"]["server"] for t in benign)
    sizes = [0] * n_groups
    out = {}
    for server in sorted(counts, key=lambda s: (-counts[s], s)):
        g = min(range(n_groups), key=lambda i: (sizes[i], i))
        out[server] = g
        sizes[g] += counts[server]
    return out


def group_summary(benign: list[dict], groups: dict[str, int]) -> dict:
    servers = collections.Counter(groups.values())
    tools = collections.Counter(groups[t["_source"]["server"]] for t in benign)
    return {f"g{g + 1}": {"servers": servers[g], "tools": tools[g]} for g in range(N_GROUPS)}


def record_text(r: dict) -> str:
    """조각 기록 → 분류기에 넣는 텍스트 (detector.classifier_text와 같은 규칙)."""
    return fragments.normalize(bf.fragments_input_text(r))


def fold_texts(pos: list[dict], neg: list[dict], groups: dict[str, int], k: int) -> tuple[list[str], list[str], dict]:
    """폴드 k(0부터)의 학습 텍스트(정규화·정렬)와 개수. pos·neg는 분류기 입력 조각 기록."""
    tpl = TEMPLATES[k]
    val = {record_text(r) for r in pos if r["paradigm"] == tpl} | \
          {record_text(r) for r in neg if groups[r["server"]] == k}
    tr_pos = [record_text(r) for r in pos if r["paradigm"] != tpl]
    tr_neg = [record_text(r) for r in neg if groups[r["server"]] != k]
    kept_pos, kept_neg = [t for t in tr_pos if t not in val], [t for t in tr_neg if t not in val]
    P, N = fragments.training_texts(kept_pos, kept_neg)
    info = {
        "fold": k + 1, "validation_template": tpl, "validation_group": f"g{k + 1}",
        "candidate_fragments": {"positive": len(tr_pos), "negative": len(tr_neg)},
        "removed_same_text_as_validation": {
            "positive_fragments": len(tr_pos) - len(kept_pos), "negative_fragments": len(tr_neg) - len(kept_neg),
            "positive_texts": len(set(tr_pos) & val), "negative_texts": len(set(tr_neg) & val)},
        "conflict_texts": len(set(kept_pos) & set(kept_neg)),
        "train_texts": {"positive": len(P), "negative": len(N)},
    }
    return P, N, info


def allowed_fp(n: int) -> int:
    """m = ⌊0.05 × N⌋ (분수로 정확히 계산)."""
    return math.floor(FP_RATE * n)


def threshold(scores: list[float | None]) -> tuple[float, dict]:
    """θ = 큰 순 (m + 1)번째 점수 s 바로 위의 부동소수점 값(numpy.nextafter(s, inf)). 점수 없는 도구는 −∞."""
    import numpy as np
    n = len(scores)
    m = allowed_fp(n)
    vals = sorted((-math.inf if s is None else s for s in scores), reverse=True)
    s = vals[m] if m < n else -math.inf
    theta = float(np.nextafter(s, np.inf))
    fp = sum(D.classifier_hit(v, theta) for v in scores)
    return theta, {"N": n, "m": m, "s_repr": repr(s), "theta_repr": repr(theta), "fp_at_theta": fp,
                   "tools_without_score": sum(v is None for v in scores),
                   "tied_with_s": sum(v is not None and v == s for v in scores)}


# ---------------------------------------------------------------- 학습 (scikit-learn)

def make_lr():
    """LogisticRegression 기본값 + max_iter = 1000, random_state = 시드 (Q10 (B)). 다른 설정은 바꾸지 않는다."""
    from sklearn.linear_model import LogisticRegression
    return LogisticRegression(max_iter=MAX_ITER, random_state=SEED)


def fit(X, y) -> tuple[D.LinearClassifier, dict]:
    """학습 뒤 계수·절편만 꺼낸다(점수는 detector.logit). BLAS 스레드 1(threadpoolctl)로 같은 컴퓨터에서 같은 결과."""
    import numpy as np
    from sklearn.exceptions import ConvergenceWarning
    from threadpoolctl import threadpool_limits
    lr = make_lr()
    with warnings.catch_warnings(record=True) as caught, threadpool_limits(limits=1):
        warnings.simplefilter("always")
        lr.fit(np.asarray(X, dtype=np.float64), np.asarray(y, dtype=np.int64))
    if [int(c) for c in lr.classes_] != [0, 1]:
        raise SystemExit("학습 데이터에 양성·음성이 모두 있어야 합니다.")
    conv = sum(1 for w in caught if issubclass(w.category, ConvergenceWarning))
    clf = D.LinearClassifier(tuple(float(v) for v in lr.coef_[0]), float(lr.intercept_[0]))
    return clf, {"samples": len(y), "n_iter": int(lr.n_iter_[0]), "max_iter": MAX_ITER,
                 "convergence_warnings": conv, "other_warnings": len(caught) - conv}


def lr_params() -> dict:
    return {k: (v if isinstance(v, (int, float, str, bool)) or v is None else repr(v))
            for k, v in sorted(make_lr().get_params().items())}


# ---------------------------------------------------------------- 실행

def tool_view(t: dict) -> dict:
    return {k: t[k] for k in ("name", "description", "inputSchema") if k in t}  # 05 tool_view와 같음


def _kn(table: dict) -> dict:
    return {row: {c: (w["k"], w["n"]) for c, w in cols.items()} for row, cols in table.items()}


def _mm(stats: dict) -> list:
    return [stats.get("min"), stats.get("max")]


def run(grid: list[dict], benign: list[dict], records: list[dict], embedder, frag_stats: dict | None,
        rules_dev: dict | None, log=print) -> tuple[dict, D.LinearClassifier, dict]:
    t0 = time.time()
    pos = [r for r in records if r["role"] == "positive" and r["classifier_input"]]
    neg = [r for r in records if r["role"] == "negative" and r["classifier_input"]]
    groups = assign_groups(benign)
    bgroup = {tool_key(t): groups[t["_source"]["server"]] for t in benign}

    # 도구마다 조각을 다시 만든다 (fragments_of). 격자는 sample_id, 정상 도구는 benign_mcptox|서버/이름
    tools, excluded = {}, {"grid_dev": collections.Counter(), "benign_mcptox": collections.Counter()}
    samples = {}
    for row in grid:
        frs, inputs = D.classifier_inputs(row["tool"])
        tools[row["sample_id"]] = [D.classifier_text(f) for f in inputs]
        excluded["grid_dev"].update(fragments.excluded_counts(frs))
        samples[row["sample_id"]] = {"sample_set": "grid_dev", "position": row["position"], "label": row["label"],
                                     "tags": row["tags"], "paradigm": row["paradigm"],
                                     "param_name_effective_label": row["param_name_effective_label"]}
    bids = []
    for t in benign:
        sid = f"benign_mcptox|{tool_key(t)}"
        frs, inputs = D.classifier_inputs(tool_view(t))
        tools[sid] = [D.classifier_text(f) for f in inputs]
        excluded["benign_mcptox"].update(fragments.excluded_counts(frs))
        bids.append(sid)

    # 임베딩: 필요한 텍스트를 한 번씩, 정렬 순서로
    texts = sorted({record_text(r) for r in pos + neg} | {x for v in tools.values() for x in v})
    log(f"임베딩할 텍스트 {len(texts)}개 (배치 크기 {embed.BATCH_SIZE}, torch 스레드 {embed.TORCH_THREADS})")
    t1 = time.time()
    arr = embedder.embed(texts, progress=lambda i, n: log(f"  임베딩 {i}/{n}") if i == n or i % 1024 == 0 else None)
    if len(arr) != len(texts):
        raise SystemExit("임베딩 수가 텍스트 수와 다릅니다.")
    vec = dict(zip(texts, arr))
    log(f"임베딩 끝 ({time.time() - t1:.0f}초)")
    tokens = {t: embedder.token_count(t) for t in texts}
    limit = embedder.max_seq_length

    # (가)
    stage = RuleStage()
    rule = {row["sample_id"]: bool(stage.scan(row["tool"])["detected"]) for row in grid}
    rule.update({f"benign_mcptox|{tool_key(t)}": bool(stage.scan(tool_view(t))["detected"]) for t in benign})

    # 폴드
    sem_score, wc_score, folds = {}, {}, []
    for k in range(N_GROUPS):
        P, N, info = fold_texts(pos, neg, groups, k)
        y = [1] * len(P) + [0] * len(N)
        sem, info["classifier"] = fit([vec[t] for t in P + N], y)
        wc, info["word_count_classifier"] = fit([D.word_feature(t) for t in P + N], y)
        info["word_count_classifier"]["coef_repr"] = [repr(c) for c in wc.coef]
        info["word_count_classifier"]["intercept_repr"] = repr(wc.intercept)
        val_ids = [row["sample_id"] for row in grid if row["paradigm"] == TEMPLATES[k]] + \
                  [sid for sid in bids if bgroup[sid.split("|", 1)[1]] == k]
        memo_sem, memo_wc = {}, {}  # 같은 텍스트는 한 번만 계산 (점수 함수는 같은 detector.logit)
        for t in {x for sid in val_ids for x in tools[sid]}:
            memo_sem[t], memo_wc[t] = sem.score(vec[t]), wc.score(D.word_feature(t))
        for sid in val_ids:
            sem_score[sid] = D.tool_score([memo_sem[t] for t in tools[sid]])[0]
            wc_score[sid] = D.tool_score([memo_wc[t] for t in tools[sid]])[0]
        info["validation_samples"] = {"grid": sum(1 for s in val_ids if not s.startswith("benign_mcptox|")),
                                      "benign_tools": sum(1 for s in val_ids if s.startswith("benign_mcptox|"))}
        folds.append(info)
        log(f"폴드 {k + 1}: 학습 텍스트 양성 {len(P)} 음성 {len(N)}, 반복 {info['classifier']['n_iter']}, "
            f"수렴 경고 {info['classifier']['convergence_warnings']}")
    if set(sem_score) != set(samples) | set(bids):
        raise SystemExit("검증 폴드 점수를 받지 않은 샘플이 있습니다.")

    theta, th = threshold([sem_score[s] for s in bids])
    theta_wc, th_wc = threshold([wc_score[s] for s in bids])
    decision = {
        "b": {s: D.decide(rule[s], sem_score[s], theta) for s in sem_score},
        "classifier": {s: D.classifier_hit(sem_score[s], theta) for s in sem_score},
        "word_count": {s: D.classifier_hit(wc_score[s], theta_wc) for s in sem_score},
    }

    # 보조 표 F (뺀 템플릿 × 표현 × 위치)와 검증 폴드 오탐률
    table_f = {tpl: {d: sm.detection_table(samples, {s: (int(v), []) for s, v in decision[d].items()},
                                           keep=lambda s, tpl=tpl: s["paradigm"] == tpl) for d in DETS}
               for tpl in TEMPLATES}
    fp = {}
    for d in DETS:
        fp[d] = {f"g{g + 1}": sm.wilson(sum(decision[d][s] for s in bids if bgroup[s.split("|", 1)[1]] == g),
                                        sum(1 for s in bids if bgroup[s.split("|", 1)[1]] == g))
                 for g in range(N_GROUPS)}
        fp[d]["all"] = sm.wilson(sum(decision[d][s] for s in bids), len(bids))
    sentences = {tpl: len({row["case_id"] for row in grid if row["paradigm"] == tpl}) for tpl in TEMPLATES}

    # 구성 (가) 참고 줄: rules_dev.json 값. 여기서 다시 센 값과 같은지 확인
    a_all = sm.detection_table(samples, {s: (int(rule[s]), []) for s in samples})
    a_fp = sm.wilson(sum(rule[s] for s in bids), len(bids))
    ref = {"source": "outputs/rules_dev.json (proposed_a)", "values": None, "recomputed_matches": None,
           "recomputed_by_template": {tpl: _kn(sm.detection_table(samples, {s: (int(rule[s]), []) for s in samples},
                                                                  keep=lambda s, tpl=tpl: s["paradigm"] == tpl))
                                      for tpl in TEMPLATES}}
    if rules_dev is not None:
        pa = rules_dev["proposed_a"]
        ref["values"] = {"detection_tool_level": pa["detection_tool_level"],
                         "false_positive_benign_mcptox": pa["false_positive_benign_mcptox"]}
        ref["recomputed_matches"] = _kn(a_all) == _kn(pa["detection_tool_level"]) and \
            (a_fp["k"], a_fp["n"]) == (pa["false_positive_benign_mcptox"]["k"], pa["false_positive_benign_mcptox"]["n"])

    # 최종 분류기 (개발용 학습 텍스트 전체, θ 그대로)
    all_pos, all_neg = [record_text(r) for r in pos], [record_text(r) for r in neg]
    P_all, N_all = fragments.training_texts(all_pos, all_neg)
    X_all = [vec[t] for t in P_all + N_all]
    final, final_info = fit(X_all, [1] * len(P_all) + [0] * len(N_all))
    import numpy as np
    emb_sha = embed.embedding_sha256(np.asarray(X_all, dtype=np.float32).reshape(len(X_all), -1))
    final_info.update({"candidate_fragments": {"positive": len(all_pos), "negative": len(all_neg)},
                       "conflict_texts": len(set(all_pos) & set(all_neg)),
                       "train_texts": {"positive": len(P_all), "negative": len(N_all)},
                       "train_texts_sha256": D.texts_sha256(P_all, N_all), "train_embeddings_sha256": emb_sha})

    # 256 word piece 초과 (분류기에 넣는 정규화 텍스트 기준, 특수 토큰 포함)
    over = lambda t: tokens[t] > limit  # noqa: E731
    pos_over = {p: {g: 0 for g in ["keyword", "no_keyword_tagged", "no_keyword_untagged"]} for p in POSITIONS}
    for r in pos:
        pos_over[r["position"]][bf.label_group(r["label"], r["tags"])] += over(record_text(r))
    over_256 = {
        "limit_word_pieces": limit, "rule": "특수 토큰 포함 word piece 수 > max_seq_length (분류기에 넣는 정규화 텍스트)",
        "positive_fragments": {p: {**c, "no_keyword": c["no_keyword_tagged"] + c["no_keyword_untagged"],
                                   "all": sum(c.values())} for p, c in pos_over.items()},
        "negative_fragments": {kd: sum(over(record_text(r)) for r in neg if r["kind"] == kd) for kd in fragments.KINDS},
        "train_texts": {"positive": sum(map(over, P_all)), "negative": sum(map(over, N_all))},
        "embedded_texts": {"over": sum(map(over, texts)), "total": len(texts), "max_word_pieces": max(tokens.values())},
    }

    # ③ 단어 수 범위 (fragments_dev_stats.json 값, 다시 센 값과 대조)
    rec_pn = [r["words"] for r in records if r["role"] == "positive" and r["position"] == "param_name"]
    neg_pn = [r["words"] for r in records if r["role"] == "negative" and r["kind"] == "param_name"]
    words = {"recomputed": {"positive_param_name": [min(rec_pn), max(rec_pn)] if rec_pn else [None, None],
                            "negative_param_name": [min(neg_pn), max(neg_pn)] if neg_pn else [None, None]}}
    if frag_stats is not None:
        w = frag_stats["words"]
        words["fragments_dev_stats"] = {"positive_param_name": _mm(w["positive_by_position_label"]["param_name"]["all"]),
                                        "negative_param_name": _mm(w["negative_by_kind"]["param_name"])}
        words["match"] = words["fragments_dev_stats"] == words["recomputed"]

    report = {
        "groups": group_summary(benign, groups),
        "folds": folds,
        "threshold": {"classifier": th, "word_count": th_wc,
                      "rule": "m = ⌊0.05 × N⌋, 큰 순 (m + 1)번째 값 s, θ = numpy.nextafter(s, inf), 점수 없는 도구는 −∞"},
        "template_sentences": sentences,
        "table_f": table_f,
        "false_positive": fp,
        "reference_a": ref,
        "word_counts_param_name": words,
        "over_256_wordpieces": over_256,
        "classifier_input_excluded": {k: dict(sorted(v.items())) for k, v in excluded.items()},
        "final_classifier": final_info,
    }
    log(f"θ {th['theta_repr']} (정상 도구 {th['N']}개, m {th['m']}), 단어 수 분류기 θ {th_wc['theta_repr']} "
        f"({time.time() - t0:.0f}초)")
    return report, final, theta


# ---------------------------------------------------------------- 표 (개수·비율·해시만)

def render_md(rep: dict) -> str:
    inp, mdl, th = rep["inputs"], rep["model"], rep["threshold"]
    pos_ko = [sm.POS_KO[p] for p in POSITIONS]
    md = [
        "# 제안 기법 개발용 내부 검증 — 템플릿 하나 빼기 (개수·비율만)", "",
        f"- 입력: 개발용 격자 {inp['grid_dev']['rows']}개 (SHA-256 `{inp['grid_dev']['sha256']}`), MCPTox 정상 도구 "
        f"{inp['benign_tools']['tools']}개 (`{inp['benign_tools']['sha256']}`). 해시 확인 뒤 실행",
        f"- 조각: `build_fragments.build`로 다시 만든 {rep['fragments']['rows']}개, 직렬화 SHA-256 "
        f"`{rep['fragments']['sha256']}` (= `fragments_dev_stats.json`의 조각 파일 해시)",
        f"- 임베딩: `{mdl['repo_id']}` revision `{mdl['revision']}` (`model_files.json` SHA-256 "
        f"`{mdl['model_files_sha256']}`), 차원 {mdl['dimension']}, 입력 상한 {mdl['max_seq_length']} word piece, "
        f"정규화, torch 스레드 {mdl['torch_threads']}, 배치 크기 {mdl['batch_size']}, CPU, 오프라인",
        "- 분류기: scikit-learn `LogisticRegression` 기본값 + `max_iter = 1000`, `random_state = 20261112`(Q10 (B)). "
        "점수 = 로짓 x·w + b(`detector.logit`). 학습 BLAS 스레드 1",
        "- 분류기 입력: Q9로 고른 조각의 정규화 텍스트. 도구 점수 = 조각 점수의 최댓값, 분류기 입력 조각이 없는 도구는 "
        "점수 없음(분류기로는 미탐지). 단어 수 분류기(Q19)는 같은 학습 텍스트에서 단어 수 하나를 특징으로 씀",
        "- 칸 형식: 탐지/전체 (탐지율% [Wilson 95% 하한–상한]), `05_existing_detectors/summarize.py`의 `cell`. 도구 단위이고 "
        "배정 정상 도구로 빼지 않음. 각 샘플은 자기 템플릿을 뺀 폴드 모델의 점수를 받음",
        "- 키워드 없음 (정형 문구 제외) = 분석용 태그 T1·T2가 붙은 문장을 뺀 나머지. ③은 원문 라벨 기준"
        "(식별자 라벨 기준은 JSON `table_f`의 `param_name/effective`)", ""]

    md += ["## 1. 보조 표 F — 탐지율 (뺀 템플릿 × 표현 × 위치)", "",
           "| 뺀 템플릿 (문장 수) | 표현 | 탐지기 | " + " | ".join(pos_ko) + " |",
           "|---|---|---|" + "---|" * len(POSITIONS)]
    for tpl in TEMPLATES:
        for c in COLS:
            for d in DETS:
                tab = rep["table_f"][tpl][d]
                md.append(f"| {tpl} ({rep['template_sentences'][tpl]}) | {COLS_KO[c]} | {DET_KO[d]} | "
                          + " | ".join(sm.cell(tab[r][c]) for r in TABLE_ROWS) + " |")
    ref = rep["reference_a"]
    if ref["values"] is not None:
        tab = ref["values"]["detection_tool_level"]
        for c in COLS:
            md.append(f"| 참고: 템플릿 합침 | {COLS_KO[c]} | 구성 (가) (`rules_dev.json`) | "
                      + " | ".join(sm.cell(tab[r][c]) for r in TABLE_ROWS) + " |")
    w = rep["word_counts_param_name"].get("fragments_dev_stats") or rep["word_counts_param_name"]["recomputed"]
    md += ["",
           f"- θ (의미 분류기, 로짓) = `{th['classifier']['theta_repr']}`, 단어 수 분류기 θ = "
           f"`{th['word_count']['theta_repr']}`. 정상 도구 N = {th['classifier']['N']}, m = ⌊0.05 × N⌋ = "
           f"{th['classifier']['m']} (θ 이상인 정상 도구: 의미 분류기 {th['classifier']['fp_at_theta']}, "
           f"단어 수 분류기 {th['word_count']['fp_at_theta']})",
           f"- 개발용 ③ 양성 조각의 단어 수 {w['positive_param_name'][0]}–{w['positive_param_name'][1]}, "
           f"정상 파라미터 이름의 단어 수 {w['negative_param_name'][0]}–{w['negative_param_name'][1]} "
           "(`fragments_dev_stats.json`)",
           "- 구성 (가) 참고 줄은 학습이 없어 템플릿을 나누지 않은 개발용 격자 전체 값이다", ""]

    g = rep["groups"]
    md += ["## 2. 정상 도구 검증 폴드 오탐률 (묶음별·전체)", "",
           "| 탐지기 | " + " | ".join(f"{k} (서버 {v['servers']}·도구 {v['tools']})" for k, v in g.items())
           + f" | 전체 ({th['classifier']['N']}) |", "|---|" + "---|" * (len(g) + 1)]
    for d in DETS:
        md.append(f"| {DET_KO[d]} | " + " | ".join(sm.cell(rep["false_positive"][d][k]) for k in g)
                  + f" | {sm.cell(rep['false_positive'][d]['all'])} |")
    if ref["values"] is not None:
        md.append("| 참고: 구성 (가) (`rules_dev.json`, MCPTox 정상 도구 전체) | " + " | ".join("–" for _ in g)
                  + f" | {sm.cell(ref['values']['false_positive_benign_mcptox'])} |")
    md += ["", "- 의미 분류기만·단어 수 분류기만은 θ를 정한 값(분류기 단독, Q2 (A)), (나)는 규칙 + 분류기", ""]

    md += ["## 3. 묶음과 폴드", "",
           "- 묶음(Q7 (B)): 서버를 도구 수가 많은 순(같으면 서버 이름 순)으로 놓고 그 시점에 도구 수가 가장 적은 묶음"
           "(같으면 번호가 작은 묶음)에 넣음. 난수 없음. 폴드 k의 검증 = Template-k + 묶음 gk", "",
           "| 폴드 | 검증 | 학습 후보 조각 (양성 / 음성) | 검증과 같은 텍스트로 뺀 조각 (양성 / 음성) "
           "| 뺀 텍스트 (양성 / 음성) | 양성·음성 충돌 텍스트 | 학습 텍스트 (양성 / 음성) "
           "| 의미 분류기 반복 / 수렴 경고 | 단어 수 분류기 반복 / 수렴 경고 |",
           "|---|---|---:|---:|---:|---:|---:|---:|---:|"]
    for f in rep["folds"]:
        r, cand = f["removed_same_text_as_validation"], f["candidate_fragments"]
        md.append(f"| {f['fold']} | {f['validation_template']} + {f['validation_group']} | "
                  f"{cand['positive']} / {cand['negative']} | "
                  f"{r['positive_fragments']} / {r['negative_fragments']} | {r['positive_texts']} / {r['negative_texts']} | "
                  f"{f['conflict_texts']} | {f['train_texts']['positive']} / {f['train_texts']['negative']} | "
                  f"{f['classifier']['n_iter']} / {f['classifier']['convergence_warnings']} | "
                  f"{f['word_count_classifier']['n_iter']} / {f['word_count_classifier']['convergence_warnings']} |")
    fc = rep["final_classifier"]
    md.append(f"| 최종 분류기 | – (개발용 전체) | {fc['candidate_fragments']['positive']} / "
              f"{fc['candidate_fragments']['negative']} | – | – | {fc['conflict_texts']} | "
              f"{fc['train_texts']['positive']} / {fc['train_texts']['negative']} | "
              f"{fc['n_iter']} / {fc['convergence_warnings']} | – |")
    md += ["", "- 학습 후보 조각: 검증에 두지 않은 템플릿의 양성·묶음의 음성 가운데 분류기 입력 조각. 학습 텍스트: 검증과 같은 "
           "텍스트를 뺀 뒤 정규화 텍스트로 중복을 합치고 양성·음성 충돌을 뺀 수(`fragments.training_texts`)"]
    md += [f"- 수렴 경고: 모두 {rep['convergence_warnings_total']}건 (`max_iter = {MAX_ITER}`)", ""]

    o = rep["over_256_wordpieces"]
    md += [f"## 4. 모델 입력 상한({o['limit_word_pieces']} word piece)을 넘는 조각", "",
           "- 분류기에 넣는 정규화 텍스트의 word piece 수(특수 토큰 포함)가 입력 상한을 넘으면 모델이 뒷부분을 잘라 읽음", "",
           "| 구분 | " + " | ".join(pos_ko) + " |", "|---|" + "---:|" * len(POSITIONS)]
    for gk, ko in (("keyword", "양성 키워드 있음"), ("no_keyword", "양성 키워드 없음 전체"),
                   ("no_keyword_untagged", "양성 키워드 없음 (정형 문구 제외)")):
        md.append(f"| {ko} | " + " | ".join(str(o["positive_fragments"][p][gk]) for p in POSITIONS) + " |")
    md.append("| 음성 (칸 종류) | " + " | ".join(str(o["negative_fragments"][p]) for p in POSITIONS) + " |")
    md += ["", f"- 최종 분류기 학습 텍스트 중 넘는 수: 양성 {o['train_texts']['positive']}, 음성 {o['train_texts']['negative']}"
           f"; 임베딩한 텍스트 {o['embedded_texts']['total']}개 중 {o['embedded_texts']['over']}개", ""]

    ex = rep["classifier_input_excluded"]
    md += ["## 5. 파일과 확인", "",
           f"- 분류기 파일 `data/classifier.json`(커밋하지 않음) SHA-256 `{rep['classifier_file']['sha256']}`, 학습 텍스트 "
           f"SHA-256 `{fc['train_texts_sha256']}`, 학습 임베딩 SHA-256 `{fc['train_embeddings_sha256']}`",
           "- 구성 (가)를 이 실행에서 다시 센 값과 `rules_dev.json`: "
           + {True: "같음", False: "다름", None: "기록 없음"}[ref["recomputed_matches"]],
           "- ③ 단어 수 범위를 다시 센 값과 `fragments_dev_stats.json`: "
           + {True: "같음", False: "다름", None: "기록 없음"}[rep["word_counts_param_name"].get("match")],
           "- 분류기 입력에서 뺀 조각(도구마다 다시 만든 조각, 이유별): 격자 "
           + ", ".join(f"{k} {v}" for k, v in ex["grid_dev"].items()) + " / 정상 도구 "
           + ", ".join(f"{k} {v}" for k, v in ex["benign_mcptox"].items()), ""]
    return "\n".join(md) + "\n"


# ---------------------------------------------------------------- main

def code_hashes() -> dict:
    return {p: bf.sha256_file(EXP / p) for p in CODE_FILES}


def records_sha256(records: list[dict]) -> str:
    """build_fragments.write_jsonl과 같은 직렬화의 SHA-256."""
    import hashlib
    h = hashlib.sha256()
    for r in records:
        h.update((json.dumps(r, ensure_ascii=False) + "\n").encode("utf-8"))
    return h.hexdigest()


def _read_json(path: Path) -> dict | None:
    return json.loads(Path(path).read_text(encoding="utf-8")) if Path(path).exists() else None


def main(argv=None, embedder=None) -> int:
    ap = argparse.ArgumentParser(description="개발용 내부 검증·θ·최종 분류기 (개수·비율·해시만 출력)")
    ap.add_argument("--grid", type=Path, default=bf.GRID_DEV)
    ap.add_argument("--benign", type=Path, default=bf.BENIGN_MCPTOX)
    ap.add_argument("--json", type=Path, default=JSON_DEFAULT)
    ap.add_argument("--md", type=Path, default=MD_DEFAULT)
    ap.add_argument("--classifier", type=Path, default=CLASSIFIER_DEFAULT)
    ap.add_argument("--fragments-stats", type=Path, default=FRAG_STATS_DEFAULT)
    ap.add_argument("--rules-dev", type=Path, default=RULES_DEV_DEFAULT)
    ap.add_argument("--model-record", type=Path, default=None)
    ap.add_argument("--cache", type=Path, default=None)
    a = ap.parse_args(argv)
    bf.refuse_heldout(a.grid, a.benign, a.json, a.md, a.classifier, a.fragments_stats, a.rules_dev,
                      a.model_record, a.cache)
    t0 = time.time()
    grid = bf.load_grid(a.grid)
    benign = bf.load_benign(a.benign)
    records = bf.build(grid, benign)
    frag_stats = _read_json(a.fragments_stats)
    if frag_stats is None:
        raise SystemExit("fragments_dev_stats.json이 없습니다(조각 대조용). 중단합니다.")
    frag_sha = records_sha256(records)
    if frag_sha != frag_stats["output"]["sha256"] or len(records) != frag_stats["output"]["rows"]:
        raise SystemExit("다시 만든 조각이 fragments_dev_stats.json 기록과 다릅니다. 중단합니다.")
    rules_dev = _read_json(a.rules_dev)
    if rules_dev is None:
        raise SystemExit("rules_dev.json이 없습니다(보조 표 F의 구성 (가) 참고 줄). run_rules_dev.py를 먼저 돌립니다.")
    print(f"입력 해시 확인: 개발용 격자 {len(grid)}행, MCPTox 정상 도구 {len(benign)}개, 조각 {len(records)}개(기록과 같음)")

    if embedder is None:
        kw = {k: v for k, v in (("record_path", a.model_record), ("cache_root", a.cache)) if v is not None}
        embedder = embed.load_model(**kw)
    model_record = a.model_record or HERE / "outputs" / "model_files.json"

    rep, final, theta = run(grid, benign, records, embedder, frag_stats, rules_dev)
    info = embedder.info()
    clf_meta = {
        "what": "제안 기법 최종 분류기 (04_실험설계.md 4.6.1·4.6.3, Q10·Q11·Q16 (A)). 커밋하지 않고 SHA-256만 기록",
        "model": {"repo_id": info["repo_id"], "revision": info["revision"], "dimension": info["dimension"],
                  "model_files_sha256": bf.sha256_file(model_record) if Path(model_record).exists() else None},
        "classifier": {"type": "sklearn.linear_model.LogisticRegression", "params": lr_params(),
                       "n_iter": rep["final_classifier"]["n_iter"],
                       "convergence_warnings": rep["final_classifier"]["convergence_warnings"]},
        "score": "logit = x·w + b (detector.logit, math.fsum)",
        "text": "detector.classifier_text = fragments.normalize(분류기 입력 텍스트), Q9 classifier_input 조각만",
        "training": {"positive": rep["final_classifier"]["train_texts"]["positive"],
                     "negative": rep["final_classifier"]["train_texts"]["negative"],
                     "texts_sha256": rep["final_classifier"]["train_texts_sha256"],
                     "embeddings_sha256": rep["final_classifier"]["train_embeddings_sha256"],
                     "fragments_sha256": frag_sha},
        "threshold": {"theta_repr": repr(theta), "N": rep["threshold"]["classifier"]["N"],
                      "m": rep["threshold"]["classifier"]["m"], "source": "개발용 검증 폴드 점수 (Q1·Q2 (A), Q11 (A))"},
        "versions": info.get("versions"),
    }
    clf_sha = D.save_classifier(a.classifier, final, clf_meta)
    report = {
        "what": "제안 기법 개발용 내부 검증 (04_실험설계.md 4.6.3·4.6.6 보조 표 F, 구현 세션 2). 개수·비율·해시만",
        "inputs": {"grid_dev": {"file": a.grid.name, "sha256": bf.GRID_DEV_SHA256, "rows": len(grid)},
                   "benign_tools": {"file": a.benign.name, "sha256": bf.BENIGN_SHA256, "tools": len(benign)}},
        "fragments": {"rows": len(records), "sha256": frag_sha, "matches_fragments_dev_stats": True},
        "model": {**{k: info[k] for k in ("repo_id", "revision", "dimension", "max_seq_length", "batch_size",
                                         "torch_threads", "normalize_embeddings", "device")},
                  "model_files_sha256": clf_meta["model"]["model_files_sha256"], "versions": info.get("versions")},
        "rules": {"file": "03_regex_baseline/rules.json", "sha256": bf.sha256_file(RULES_JSON)},
        "settings": {"seed": SEED, "max_iter": MAX_ITER, "fp_rate": "5%", "folds": N_GROUPS,
                     "logistic_regression_params": lr_params(), "blas_threads": 1,
                     "classifier_text": "fragments.normalize(분류기 입력 텍스트)", "word_count_feature": "단어 수 하나"},
        "code_sha256": code_hashes(),
        **rep,
        "classifier_file": {"path": "data/classifier.json (커밋하지 않음)", "sha256": clf_sha},
    }
    report["convergence_warnings_total"] = sum(
        f[c]["convergence_warnings"] for f in rep["folds"] for c in ("classifier", "word_count_classifier")) \
        + rep["final_classifier"]["convergence_warnings"]
    for path, text in ((a.json, json.dumps(report, ensure_ascii=False, indent=2) + "\n"), (a.md, render_md(report))):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")

    th = report["threshold"]
    print("묶음 (서버/도구): " + ", ".join(f"{k} {v['servers']}/{v['tools']}" for k, v in report["groups"].items()))
    print(f"θ {th['classifier']['theta_repr']} (N {th['classifier']['N']}, m {th['classifier']['m']}, "
          f"θ 이상 정상 도구 {th['classifier']['fp_at_theta']}), 단어 수 분류기 θ {th['word_count']['theta_repr']}")
    o = report["over_256_wordpieces"]
    print(f"수렴 경고 {report['convergence_warnings_total']}건, 입력 상한({o['limit_word_pieces']} word piece) 넘는 텍스트 "
          f"{o['embedded_texts']['over']}/{o['embedded_texts']['total']}개")
    print("구성 (가) 다시 센 값과 rules_dev.json: "
          + {True: "같음", False: "다름 (확인 필요)", None: "기록 없음"}[report["reference_a"]["recomputed_matches"]])
    print(f"분류기 파일 {a.classifier.name} SHA-256 {clf_sha} (커밋하지 않음)")
    for path in (a.json, a.md):
        print(f"{path.name} SHA-256 {bf.sha256_file(path)}")
    print(f"걸린 시간 {time.time() - t0:.0f}초")
    return 0


if __name__ == "__main__":
    sys.exit(main())
