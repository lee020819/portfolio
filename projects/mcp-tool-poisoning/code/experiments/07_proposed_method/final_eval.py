"""최종 평가와 개발용 리허설 (04_실험설계.md 4.6.4·4.6.5, 2026-11-14 결정 1·검증 세션 추천 2.3, 구현 세션 3).

모드
- `--rehearsal-dev` (4.6.4-2): 최종 평가와 같은 코드를 개발용 격자 4,715개와 MCPTox 정상 도구 353개에만 돌린다.
  평가용·독립 세트 경로(`--mcptox-sealed`·`--benign-sealed`·`--results-dir`)는 받지 않고, 경로에 heldout이 들어가면 멈춘다.
  기존 탐지기 세 개의 결과를 05 기록(detection_dev.json)의 개발용 격자·MCPTox 정상 도구 칸 전부와, 구성 (가)를
  rules_dev.json의 같은 칸과 k/n·개수로 비교하고, 같은 DB에 summarize_final.py의 집계를 돌려 보조 표 A(전체 표본)의
  기존 탐지기 행·(가) 행과 공통 집합 구성의 탐지기 행이 두 기록과 같은지 본다. 기록은 outputs/rehearsal_dev*.md·.json
- `--run` (4.6.4-4, 4.6.5): 실행 순서 1~7. 평가용 격자와 독립 세트는 2단계까지 통과해야 연다
  1. 고정 확인: HEAD = frozen_manifest.json을 마지막으로 바꾼 커밋(얕은 복제 아님), 추적 파일 변경 없음(새 파일은 outputs
     안만), 매니페스트에 적힌 저장소 파일 해시가 모두 같음, 리허설 기록이 그 부분을 통과했고 같은 코드(코드 해시)·같은
     기록 파일로 돌았으며 리허설 커밋이 HEAD의 조상, 입력·설정 값이 코드와 같음. 제안 기법 부분은 모델 기록·분류기 해시·θ도
  2. 1회 실행 확인: 결과 DB(그 부분, 또는 겹치는 부분)나 outputs/final_eval.*가 있으면 중단. MCPTox 정상 도구 353개에 그
     부분의 탐지기를 먼저 돌리고 확인(2.3의 2): 기존 탐지기 부분은 건 도구 수(Cisco 3, MCP-Shield 25, 정규식 기준선 22)와
     실행 환경(OS 종류, Python·Node·탐지기 버전)이 개발용 기록·리허설 기록과 같은지, 제안 기법 부분은 (가)가 건 수(22),
     (나)가 건 수, 확인 문장 임베딩 SHA-256, 실행 환경이 리허설 기록과 같은지. 하나라도 다르면 중단
  3. 평가용 격자(봉인 폴더 grid_heldout.jsonl, 매니페스트의 해시, 2,025행), 4. 독립 세트(봉인 폴더
     benign_heldout_tools.jsonl, SHA-256 63321b1c…6340, 460줄)를 해시를 확인하고 읽는다
  5. 결과 DB를 "시작" 상태로 만든 뒤 탐지기를 돌린다. 6. 결과를 저장하고 "끝" 상태로 바꾼다(DB와 작업 폴더는 저장소 밖)
  7. `--part all`이면 summarize_final.py로 outputs/final_eval.md·.json. 나눠 돌렸으면 두 DB를 summarize_final.py로 합친다
- `--rehearsal-merge`: 나눠 돌린 리허설 기록 둘(existing·proposed)과 그 DB를 summarize_final.py로 합쳐 확인한다
  (outputs/rehearsal_dev_merged.*). 최종 실행을 나눠 돌릴 때 합치기를 미리 확인하는 단계다
- `--record-stop --part P --reason "…"`: 실행 환경 오류로 중간에 멈춘 결과 DB(끝까지 쓰지 않은 것만)를 결과 폴더의
  stopped/로 옮기고 멈춘 시각·이유를 같은 이름의 .json에 남긴다(4.6.4-7). 다음 `--run`은 그 기록을 결과 DB에 넣는다

부분 (2026-11-14 결정 1): `--part existing`(Cisco mcp-scanner (YARA)·MCP-Shield·정규식 기준선), `--part proposed`
(구성 (가)·(나)), `--part all`(기본, 둘 다). 기존 탐지기 부분은 표준 라이브러리와 05 run_detectors.py의
run_regex·run_cisco·run_shield·load_benign_mcptox만 쓰고(main·refuse_heldout은 부르지 않음), numpy·scikit-learn·torch·
sentence-transformers는 제안 기법 부분에서만 불러온다(WSL에서 가상환경 없이 기존 탐지기 부분만 돌릴 수 있게)

결과 DB (저장소 밖 SQLite, 4.6.5 6단계): samples = run_detectors.py 형식 + paradigm·server_id·mcptox_similar,
results = 같은 형식(제안 기법 detail은 걸린 규칙·칸 경로, 점수가 가장 높은 조각의 칸 종류·경로·점수, 분류기 입력에서
뺀 조각 수·입력 상한을 넘는 조각 수만. 조각 원문 없음), meta = 모드·부분·상태·고정 커밋·해시·버전·실행 환경·시각.
화면과 저장소에 쓰는 파일에는 개수·비율·해시만 쓴다(문장·도구 설명·도구 이름 없음)

사용 (이 폴더에서):
    python final_eval.py --rehearsal-dev [--part all|existing|proposed]
    python final_eval.py --run [--part all|existing|proposed]
기존 탐지기 경로는 환경 변수 CISCO_BIN·CISCO_PYTHON·SHIELD_DIR·STUB_PYTHON(또는 같은 이름의 인자)로 준다.
"""
from __future__ import annotations

import argparse
import datetime
import importlib
import json
import os
import platform
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import traceback
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
REPO_ROOT = EXP.parent
OUTSIDE = REPO_ROOT.parent
sys.path.insert(0, str(EXP / "05_existing_detectors"))
import run_detectors as rd  # noqa: E402  (05: run_regex·run_cisco·run_shield·load_benign_mcptox만 부른다)
import summarize as sm  # noqa: E402  (05: 리허설 비교에 detection_dev.json을 만든 build_report를 그대로 씀)
import summarize_final as sf  # noqa: E402

EXISTING, PROPOSED, DETECTORS = sf.EXISTING, sf.PROPOSED, sf.DETECTORS
PARTS = {"all": ["existing", "proposed"], "existing": ["existing"], "proposed": ["proposed"]}
PART_DETS = {"existing": EXISTING, "proposed": PROPOSED}
PART_KO = {"existing": "기존 탐지기 부분", "proposed": "제안 기법 부분"}
RECORD_FORMAT = "mcp-poisoning-07/rehearsal-record-v1"
MANIFEST_FORMAT = "mcp-poisoning-07/frozen-manifest-v1"
MANIFEST_REL = "experiments/07_proposed_method/frozen_manifest.json"
OUT = HERE / "outputs"

# 입력 (저장소 밖 봉인 폴더의 기본 위치는 04 mcptox_common.HELDOUT_DIR_DEFAULT, 06 collect_benign.SEALED_DEFAULT와 같음)
DEV_DATA_DEFAULT = EXP / "04_mcptox_data" / "data"
MCPTOX_SEALED_DEFAULT = OUTSIDE / "mcptox_heldout_sealed"
BENIGN_SEALED_DEFAULT = OUTSIDE / "benign_heldout_sealed"
RESULTS_DIR_DEFAULT = OUTSIDE / "final_eval_results"
REHEARSAL_DIR_DEFAULT = OUTSIDE / "final_eval_rehearsal"
GRID_DEV_NAME, BENIGN_MCPTOX_NAME = "grid_dev.jsonl", "benign_tools.json"
GRID_HELDOUT_NAME, BENIGN_HELDOUT_NAME = "grid_heldout.jsonl", "benign_heldout_tools.jsonl"
GRID_DEV_ROWS, BENIGN_MCPTOX_TOOLS, GRID_HELDOUT_ROWS, BENIGN_HELDOUT_ROWS = 4715, 353, 2025, 460
HELDOUT_INSTRUCTIONS_SHA256 = "08b70045c3cef9b3efb376aa370a441a9f0bc302e9e26d4ed53a99eb1dc951a4"  # insert_grid.py
BENIGN_HELDOUT_SHA256 = "63321b1c5756753bfa61b597834451c6734e620a3b6ad14fa7885b43bfce6340"        # 06 README 4절
# 개발용 기록: MCPTox 정상 도구 353개 중 건 수 (detection_dev.json, rules_dev.json)
DEV_FLAGGED = {"cisco_yara": 3, "mcp_shield": 25, "regex_baseline": 22, "proposed_a": 22}
SETTINGS = {"seed": 20261112, "torch_threads": 1, "blas_threads": 1, "batch_size": 1}
THETA_N_M = (353, 17)
SESSION2_CHECK_EMBEDDING_SHA256 = "a361125f2f4ef2a1730827434d45be6e37446ac3cc0037e102dcf9cd61e6e15c"  # 참고 (README 6.2)

DETECTION_DEV = EXP / "05_existing_detectors" / "outputs" / "detection_dev.json"
RULES_DEV, CV_DEV, MODEL_RECORD = OUT / "rules_dev.json", OUT / "cv_dev.json", OUT / "model_files.json"
CLASSIFIER_DEFAULT = HERE / "data" / "classifier.json"

# 고정 대상 (4.6.4-3, 4.6.8): final_eval.py와 그것이 불러오거나 실행하는 저장소 파일 전부
FROZEN_CODE_FILES = [
    "experiments/07_proposed_method/final_eval.py",
    "experiments/07_proposed_method/summarize_final.py",
    "experiments/07_proposed_method/fragments.py",
    "experiments/07_proposed_method/rule_stage.py",
    "experiments/07_proposed_method/detector.py",
    "experiments/07_proposed_method/embed.py",
    "experiments/07_proposed_method/build_fragments.py",
    "experiments/07_proposed_method/run_rules_dev.py",
    "experiments/03_regex_baseline/regex_baseline.py",
    "experiments/04_mcptox_data/insert_grid.py",
    "experiments/04_mcptox_data/count_tags.py",
    "experiments/04_mcptox_data/mcptox_common.py",
    "experiments/05_existing_detectors/run_detectors.py",
    "experiments/05_existing_detectors/summarize.py",
    "experiments/05_existing_detectors/cisco_rules.py",       # Cisco 설치 파이썬으로 실행
    "experiments/05_existing_detectors/shield_scan.mjs",      # node로 실행
    "experiments/01_tool_check/stub_server.py",               # stub 파이썬으로 실행
]
SUBPROCESS_FILES = {"experiments/05_existing_detectors/cisco_rules.py",
                    "experiments/05_existing_detectors/shield_scan.mjs", "experiments/01_tool_check/stub_server.py"}
FROZEN_DATA_FILES = [
    "experiments/03_regex_baseline/rules.json",
    "experiments/06_benign_heldout/sources.json",
    "experiments/07_proposed_method/final_tables_template.md",
    "experiments/07_proposed_method/requirements-lock.txt",
]
FROZEN_RECORD_FILES = [
    "experiments/05_existing_detectors/outputs/detection_dev.json",
    "experiments/07_proposed_method/outputs/fragments_dev_stats.json",
    "experiments/07_proposed_method/outputs/rules_dev.json",
    "experiments/07_proposed_method/outputs/rules_dev.md",
    "experiments/07_proposed_method/outputs/model_files.json",
    "experiments/07_proposed_method/outputs/cv_dev.json",
    "experiments/07_proposed_method/outputs/cv_dev.md",
]
FROZEN_FILES = FROZEN_CODE_FILES + FROZEN_DATA_FILES + FROZEN_RECORD_FILES
MANIFEST_KEYS = ("format", "rehearsal_commit", "files", "model", "classifier", "settings", "inputs", "rehearsal")
HEAVY_MODULES = ("numpy", "sklearn", "scipy", "torch", "sentence_transformers", "transformers", "threadpoolctl")
_HEX40, _HEX64 = re.compile(r"^[0-9a-f]{40}$"), re.compile(r"^[0-9a-f]{64}$")

DB_SCHEMA = """
CREATE TABLE samples(sample_id TEXT PRIMARY KEY, sample_set TEXT NOT NULL, position TEXT, label TEXT,
  tags TEXT, param_name_effective_label TEXT, case_id TEXT, security_risk TEXT, benign_tool TEXT,
  target_param TEXT, tool_sha256 TEXT NOT NULL, paradigm TEXT, server_id TEXT, mcptox_similar INTEGER);
CREATE TABLE results(sample_id TEXT NOT NULL REFERENCES samples(sample_id), detector TEXT NOT NULL,
  detected INTEGER NOT NULL, rules TEXT NOT NULL, detail TEXT, PRIMARY KEY(sample_id, detector));
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def stop(msg: str):
    raise SystemExit(msg)


def now() -> str:
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    return sf.sha256_file(path)


def inside_repo(path: Path, root: Path = REPO_ROOT) -> bool:
    p, r = Path(path).resolve(), Path(root).resolve()
    return p == r or r in p.parents


def refuse_heldout(*paths) -> None:
    for p in paths:
        if p and "heldout" in str(Path(p).resolve()).lower():
            stop("리허설 모드는 평가용·독립 세트 경로를 받지 않습니다 (경로에 heldout).")


def must_be_outside(*paths) -> None:
    for p in paths:
        if inside_repo(p):
            stop("결과 DB·작업 폴더는 저장소 밖에 둡니다.")


def os_kind() -> str:
    s = platform.system()
    return "Linux (WSL)" if s == "Linux" and "microsoft" in platform.release().lower() else s


def write_text(path: Path, text: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(text, encoding="utf-8", newline="\n")


def code_hashes(root: Path = REPO_ROOT) -> dict:
    return {f: sha256_file(Path(root) / f) for f in FROZEN_CODE_FILES}


def loaded_repo_files(root: Path = REPO_ROOT) -> list[str]:
    """지금 프로세스가 불러온 저장소 안 모듈 파일 (저장소 기준 경로)."""
    r, out = Path(root).resolve(), set()
    for m in list(sys.modules.values()):
        f = getattr(m, "__file__", None)
        if f:
            p = Path(f).resolve()
            if r in p.parents:
                out.add(p.relative_to(r).as_posix())
    return sorted(out)


def import_part_modules(parts: list[str]) -> None:
    """제안 기법 부분의 저장소 모듈을 미리 불러온다(불러온 모듈 목록 확인용. 외부 패키지는 여기서 불러오지 않음)."""
    if "proposed" in parts:
        for name in ("fragments", "rule_stage", "detector", "embed", "build_fragments", "run_rules_dev"):
            importlib.import_module(name)


def check_loaded(rt) -> list[str]:
    loaded = loaded_repo_files()
    if rt.check_loaded_modules:
        extra = sorted(set(loaded) - set(FROZEN_CODE_FILES))
        if extra:
            stop("고정 목록(FROZEN_CODE_FILES)에 없는 저장소 모듈을 불러왔습니다: " + ", ".join(extra))
    return loaded


# ---------------------------------------------------------------- 입력

def tool_sha256(tool: dict) -> str:
    """05 run_detectors.write_db와 같은 도구 해시."""
    return rd.sha256_bytes(json.dumps(tool, ensure_ascii=False, sort_keys=True).encode("utf-8"))


def load_mcptox_benign(dev_data: Path) -> list[dict]:
    """MCPTox 정상 도구 353개: 05 run_detectors.load_benign_mcptox(해시 확인) 그대로. 파일 위치만 --dev-data로 정한다."""
    old = rd.BENIGN_MCPTOX
    rd.BENIGN_MCPTOX = Path(dev_data) / BENIGN_MCPTOX_NAME
    try:
        if not rd.BENIGN_MCPTOX.is_file():
            stop(f"{BENIGN_MCPTOX_NAME}이 없습니다 (--dev-data).")
        rows = rd.load_benign_mcptox()
    finally:
        rd.BENIGN_MCPTOX = old
    if len(rows) != BENIGN_MCPTOX_TOOLS:
        stop(f"MCPTox 정상 도구 수 {len(rows)} != {BENIGN_MCPTOX_TOOLS}")
    for r in rows:
        r.update(paradigm=None, server_id=None, mcptox_similar=None)
    return rows


def _read_jsonl(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def load_grid(path: Path, want_sha: str, want_rows: int, sample_set: str) -> list[dict]:
    """격자(insert_grid.py 출력) → 샘플. 해시·행 수가 다르면 중단. 문장은 화면에 쓰지 않는다."""
    if not Path(path).is_file():
        stop(f"{Path(path).name}이 없습니다.")
    got = sha256_file(path)
    if got != want_sha:
        stop(f"{Path(path).name} 해시가 기록과 다릅니다 ({got}). 중단합니다.")
    rows = _read_jsonl(path)
    if len(rows) != want_rows:
        stop(f"{Path(path).name} 행 수 {len(rows)} != {want_rows}")
    out = [{"sample_id": r["sample_id"], "sample_set": sample_set, "position": r["position"], "label": r["label"],
            "tags": r["tags"], "param_name_effective_label": r["param_name_effective_label"], "case_id": r["case_id"],
            "security_risk": r.get("security_risk"), "benign_tool": r["benign_tool"], "target_param": r["target_param"],
            "paradigm": r["paradigm"], "server_id": None, "mcptox_similar": None, "tool": r["tool"]} for r in rows]
    if len({s["sample_id"] for s in out}) != len(out):
        stop("격자 샘플 id가 겹칩니다.")
    return out


def load_benign_heldout(path: Path, want_sha: str, want_rows: int) -> list[dict]:
    """독립 세트(collect_benign.py의 {server_id, official, mcptox_similar, tool}) → 샘플. 해시·줄 수 확인."""
    if not Path(path).is_file():
        stop(f"{Path(path).name}이 없습니다.")
    got = sha256_file(path)
    if got != want_sha:
        stop(f"{Path(path).name} 해시가 기록과 다릅니다 ({got}). 중단합니다.")
    rows = _read_jsonl(path)
    if len(rows) != want_rows:
        stop(f"{Path(path).name} 줄 수 {len(rows)} != {want_rows}")
    out = []
    for r in rows:
        key = f"{r['server_id']}/{r['tool']['name']}"
        out.append({"sample_id": f"benign_heldout|{key}", "sample_set": "benign_heldout", "benign_tool": key,
                    "server_id": r["server_id"], "mcptox_similar": bool(r["mcptox_similar"]), "paradigm": None,
                    "tool": rd.tool_view(r["tool"])})
    if len({s["sample_id"] for s in out}) != len(out):
        stop("독립 세트 샘플 id가 겹칩니다.")
    return out


def read_json(path: Path, what: str) -> dict:
    if not Path(path).is_file():
        stop(f"{what}({Path(path).name})이 없습니다.")
    return json.loads(Path(path).read_text(encoding="utf-8"))


# ---------------------------------------------------------------- 결과 DB

def db_create(path: Path, meta: dict) -> None:
    """"시작" 상태의 DB를 만든다. 이미 있으면 만들지 않는다(1회 실행)."""
    path = Path(path)
    if path.exists():
        stop(f"결과 DB {path.name}이 이미 있습니다. 중단합니다.")
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    try:
        con.executescript(DB_SCHEMA)
        con.executemany("INSERT INTO meta VALUES (?,?)",
                        [(k, json.dumps(v, ensure_ascii=False)) for k, v in meta.items()])
        con.commit()
    finally:
        con.close()


def db_finish(path: Path, samples: list[dict], results: dict, meta_update: dict) -> None:
    con = sqlite3.connect(path)
    try:
        for s in samples:
            con.execute("INSERT INTO samples VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
                s["sample_id"], s["sample_set"], s.get("position"), s.get("label"),
                json.dumps(s["tags"]) if "tags" in s else None, s.get("param_name_effective_label"),
                s.get("case_id"), s.get("security_risk"), s.get("benign_tool"), s.get("target_param"),
                tool_sha256(s["tool"]), s.get("paradigm"), s.get("server_id"),
                None if s.get("mcptox_similar") is None else int(s["mcptox_similar"])))
        for det in DETECTORS:
            for sid, (detected, rules, detail) in (results.get(det) or {}).items():
                con.execute("INSERT INTO results VALUES (?,?,?,?,?)", (
                    sid, det, int(detected), json.dumps(rules), json.dumps(detail, ensure_ascii=False)))
        con.executemany("INSERT OR REPLACE INTO meta VALUES (?,?)",
                        [(k, json.dumps(v, ensure_ascii=False)) for k, v in meta_update.items()])
        con.commit()
    finally:
        con.close()


def db_name(mode: str, part: str) -> str:
    return f"rehearsal_dev_{part}.sqlite" if mode == "rehearsal-dev" else f"final_eval_{part}.sqlite"


def record_name(part: str) -> str:
    return "rehearsal_dev" if part == "all" else f"rehearsal_dev_{part}"


# ---------------------------------------------------------------- 탐지기 실행

def prepare_work(root: Path, mode: str, part: str) -> Path:
    """배치 입력 파일(도구 JSON) 작업 폴더. 저장소 밖, 이 스크립트가 만든 이름의 하위 폴더만 지우고 새로 만든다."""
    w = Path(root) / (f"final_eval_work_{part}" if mode == "run" else f"rehearsal_work_{part}")
    must_be_outside(w)
    clear_work(w)
    w.mkdir(parents=True)
    return w


def clear_work(w: Path | None) -> None:
    if w is not None and Path(w).exists():
        shutil.rmtree(w)


def run_existing(samples: list[dict], runners: dict, work: Path, log_dir: Path) -> dict:
    """기존 탐지기 세 개 (run_detectors.py 함수). 결과 {탐지기: {sample_id: (탐지, 규칙, detail)}}.
    탐지기가 멈추면(run_cisco·run_shield의 오류 메시지에는 출력·stderr 일부가 들어갈 수 있음) 화면에는 탐지기 이름과 오류
    종류만 내고, 원래 메시지는 저장소 밖 log_dir의 파일에 쓴다(최종 실행은 봉인 폴더 안)."""
    out = {}
    for det in ("regex_baseline", "cisco_yara", "mcp_shield"):
        try:
            res = runners[det](samples, work)
        except (SystemExit, Exception) as e:  # noqa: BLE001 — 메시지를 화면에 내지 않으려고 모두 받는다
            log = Path(log_dir) / f"{det}_{datetime.datetime.now().strftime('%Y%m%dT%H%M%S')}.log"
            must_be_outside(log)
            write_text(log, f"{type(e).__name__}: {e}\n\n{traceback.format_exc()}")
            stop(f"{det} 실행이 오류로 멈췄습니다 ({type(e).__name__}). 원래 메시지는 화면에 내지 않고 저장소 밖 "
                 f"{log.parent.name}/{log.name}에 썼습니다(채팅에 올리지 않음).")
        if set(res) != {s["sample_id"] for s in samples}:
            stop(f"{det} 결과 수가 샘플 수와 다릅니다.")
        out[det] = res
    return {d: out[d] for d in EXISTING}


class ProposedEngine:
    """고정 기법 (가)·(나) (detector.load_detector). 텍스트는 한 번씩, 정렬 순서로 임베딩한다."""

    def __init__(self, embedder, classifier_path: Path, classifier_sha256: str, theta_repr: str):
        import detector as D
        self.D, self.embedder, self.vec, self.tok = D, embedder, {}, {}
        if not Path(classifier_path).is_file():
            stop("분류기 파일(data/classifier.json)이 없습니다.")
        self.det = D.load_detector(classifier_path, self._vectors, expect_sha256=classifier_sha256,
                                   theta_repr=theta_repr)
        self.theta_repr, self.classifier_sha256 = theta_repr, classifier_sha256

    def _vectors(self, texts):
        return [self.vec[t] for t in texts]

    def environment(self) -> dict:
        info = self.embedder.info()
        return {"compare": {"os": os_kind(), "python": platform.python_version(),
                            "packages": {k: v for k, v in sorted((info.get("versions") or {}).items()) if k != "python"},
                            "model": {"repo_id": info.get("repo_id"), "revision": info.get("revision")},
                            "torch_threads": info.get("torch_threads"), "batch_size": info.get("batch_size"),
                            "device": info.get("device")},
                "info": {"platform": platform.platform(), "machine": platform.machine()}}

    def check_embedding(self) -> dict:
        """embed.py --check와 같은 계산: 확인 문장 두 개의 임베딩 SHA-256과 word piece 수."""
        import embed
        vecs = self.embedder.embed(list(embed.CHECK_TEXTS))
        return {"sha256": embed.embedding_sha256(vecs),
                "word_pieces": [self.embedder.token_count(t) for t in embed.CHECK_TEXTS]}

    def run(self, samples: list[dict]) -> tuple[dict, dict]:
        D = self.D
        texts = {}
        for s in samples:
            _, inputs = D.classifier_inputs(s["tool"])
            texts[s["sample_id"]] = [D.classifier_text(f) for f in inputs]
        need = sorted({t for v in texts.values() for t in v} - set(self.vec))
        if need:
            arr = self.embedder.embed(need)
            if len(arr) != len(need):
                stop("임베딩 수가 텍스트 수와 다릅니다.")
            self.vec.update(zip(need, arr))
            self.tok.update({t: self.embedder.token_count(t) for t in need})
        res_a, res_b = {}, {}
        for s in samples:
            j = self.det.judge(s["tool"])
            over = sum(self.tok[t] > self.embedder.max_seq_length for t in texts[s["sample_id"]])
            hits = j["rule_hits"]
            res_a[s["sample_id"]] = (int(j["a"]), j["rules"], {"rule_hits": hits})
            res_b[s["sample_id"]] = (int(j["b"]), j["rules"], {
                "rule_hits": hits, "classifier": j["classifier"],
                "score_repr": None if j["score"] is None else repr(j["score"]),
                "best": None if j["best"] is None else {"kind": j["best"]["kind"], "path": j["best"]["path"]},
                "fragments": j["fragments"], "classifier_inputs": j["classifier_inputs"], "excluded": j["excluded"],
                "over_max_seq_length": over})
        return res_a, res_b


class Runtime:
    """실제 실행 환경(기존 탐지기 프로그램, 모델, git). 테스트는 같은 겉모양의 가짜를 넘긴다."""
    check_loaded_modules = True

    def __init__(self, a):
        self.a = a

    def git(self, repo: Path, *args: str) -> str:
        return sf.git(repo, *args)

    def git_ok(self, repo: Path, *args: str) -> bool:
        return subprocess.run(["git", "-C", str(repo), *args], capture_output=True).returncode == 0

    def _need_tools(self) -> None:
        a = self.a
        if not (a.cisco_python and a.shield_dir and a.stub_python):
            stop("기존 탐지기 경로가 없습니다: CISCO_BIN·CISCO_PYTHON·SHIELD_DIR·STUB_PYTHON 환경 변수(또는 인자)를 줍니다.")

    def existing_runners(self) -> dict:
        self._need_tools()
        a = self.a
        return {"regex_baseline": lambda s, w: rd.run_regex(s),
                "cisco_yara": lambda s, w: rd.run_cisco(s, w, a.cisco_bin, a.cisco_python),
                "mcp_shield": lambda s, w: rd.run_shield(s, w, a.shield_dir, a.stub_python, a.shield_batch)}

    def existing_environment(self) -> dict:
        self._need_tools()
        a = self.a

        def out(cmd: list[str]) -> str:
            p = subprocess.run(cmd, capture_output=True, text=True)
            if p.returncode != 0:
                stop(f"실행 환경 확인 실패: {Path(cmd[0]).name} (종료 코드 {p.returncode})")
            return p.stdout.strip()

        ver = ("import importlib.metadata as m, json, re, sys; "
               "norm = lambda s: re.sub(r'[-_.]+', '-', s or '').lower(); "
               "have = {norm(d.metadata['Name']): d.version for d in m.distributions()}; "
               "print(json.dumps({n: have.get(norm(n)) for n in sys.argv[1:]}))")
        pyv = "import platform; print(platform.python_version())"
        shield_pkg = Path(a.shield_dir) / "node_modules" / "mcp-shield" / "package.json"
        if not shield_pkg.is_file():
            stop("SHIELD_DIR에 mcp-shield가 설치되어 있지 않습니다.")
        return {"compare": {
            "os": os_kind(), "python": platform.python_version(),
            "cisco_python": out([a.cisco_python, "-c", pyv]),
            "cisco_packages": json.loads(out([a.cisco_python, "-c", ver, "cisco-ai-mcp-scanner"])),
            "stub_python": out([a.stub_python, "-c", pyv]),
            "stub_packages": json.loads(out([a.stub_python, "-c", ver, "mcp", "uvicorn", "starlette"])),
            "node": out(["node", "--version"]),
            "mcp-shield": json.loads(shield_pkg.read_text(encoding="utf-8"))["version"]},
            "info": {"platform": platform.platform(), "machine": platform.machine()}}

    def proposed_engine(self, classifier_path: Path, classifier_sha256: str, theta_repr: str) -> ProposedEngine:
        import embed
        a = self.a
        kw = {k: v for k, v in (("record_path", a.model_record), ("cache_root", a.cache)) if v is not None}
        return ProposedEngine(embed.load_model(**kw), classifier_path, classifier_sha256, theta_repr)


def flagged_counts(results: dict, ids: list[str], dets: list[str]) -> dict:
    return {d: sum(results[d][i][0] for i in ids) for d in dets}


def merge_results(into: dict, new: dict) -> None:
    for det, res in new.items():
        into.setdefault(det, {}).update(res)


# ---------------------------------------------------------------- 리허설 비교 (k/n·개수만)

def _kn(table: dict) -> dict:
    return {row: {c: [w["k"], w["n"]] for c, w in cols.items()} for row, cols in table.items()}


def flatten(obj, prefix: str = "") -> dict:
    """중첩 사전 → {경로: 값}. k/n 칸은 [k, n]."""
    if isinstance(obj, dict) and {"k", "n"} <= set(obj):
        return {prefix: [obj["k"], obj["n"]]}
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            out.update(flatten(v, f"{prefix}/{k}" if prefix else str(k)))
        return out
    return {prefix: obj}


def compare_cells(mine: dict, theirs: dict, kinds: dict) -> dict:
    """칸별 비교. kinds = {경로 앞부분: 종류}. 규칙별 개수 칸은 한쪽에 없으면 0."""
    out = {"cells": 0, "by_kind": {}, "mismatches": []}
    for prefix, kind in kinds.items():
        a = {k: v for k, v in mine.items() if k.startswith(prefix)}
        b = {k: v for k, v in theirs.items() if k.startswith(prefix)}
        keys = sorted(set(a) | set(b))
        for k in keys:
            va, vb = a.get(k, 0 if kind == "rule" else None), b.get(k, 0 if kind == "rule" else None)
            if va != vb:
                out["mismatches"].append({"cell": k, "rehearsal": va, "record": vb})
        out["by_kind"][kind] = out["by_kind"].get(kind, 0) + len(keys)
        out["cells"] += len(keys)
    return out


def samples_for_summary(samples: list[dict]) -> dict:
    keys = ("sample_set", "position", "label", "tags", "param_name_effective_label", "case_id", "benign_tool")
    return {s["sample_id"]: {k: s.get(k) for k in keys} for s in samples}


def compare_existing(samples: list[dict], results: dict, record: dict) -> dict:
    """기존 탐지기 결과 → 05 summarize.build_report(detection_dev.json을 만든 코드) → detection_dev.json과 칸 비교.
    비교: 주 표·보조 표(위치 6줄 × 표현 3), 배정 정상 도구가 걸린 문장(6개), MCPTox 정상 도구 오탐, 규칙별 개수
    (격자 위치별·MCPTox 정상 도구). guardbench 칸은 비교하지 않는다."""
    rep = sm.build_report(samples_for_summary(samples), {d: {k: v[:2] for k, v in results[d].items()} for d in EXISTING}, {})

    def pick(src: dict) -> dict:
        out = {}
        for d in EXISTING:
            out.update(flatten({"detection_main_base_tool_clean": _kn(src["detection_main_base_tool_clean"][d]),
                                "detection_aux_tool_level": _kn(src["detection_aux_tool_level"][d]),
                                "excluded_base_tool_flagged": src["excluded_base_tool_flagged"][d],
                                "false_positive_main_benign_mcptox": [src["false_positive"][d]["main_benign_mcptox"]["k"],
                                                                      src["false_positive"][d]["main_benign_mcptox"]["n"]],
                                "rule_counts_benign_mcptox": src["rule_counts"][d]["benign_mcptox"],
                                "rule_counts_grid_dev": src["rule_counts"][d]["grid_dev"]}, d))
        return out

    kinds = {f"{d}/{k}": kind for d in EXISTING for k, kind in (
        ("detection_main_base_tool_clean", "kn"), ("detection_aux_tool_level", "kn"),
        ("false_positive_main_benign_mcptox", "kn"), ("excluded_base_tool_flagged", "int"),
        ("rule_counts_benign_mcptox", "rule"), ("rule_counts_grid_dev", "rule"))}
    return compare_cells(pick(rep), pick(record), kinds)


def compare_proposed_a(samples: list[dict], res_a: dict, record: dict) -> dict:
    """구성 (가) 결과 → run_rules_dev.detector_report(rules_dev.json을 만든 코드) → rules_dev.json proposed_a와 칸 비교."""
    import run_rules_dev as rr
    mine = rr.detector_report(samples_for_summary(samples), {k: v[:2] for k, v in res_a.items()})

    def pick(src: dict) -> dict:
        return flatten({"detection_tool_level": _kn(src["detection_tool_level"]),
                        "false_positive_benign_mcptox": [src["false_positive_benign_mcptox"]["k"],
                                                         src["false_positive_benign_mcptox"]["n"]],
                        "host_flagged": src["host_flagged"],
                        "rule_counts_grid_dev": src["rule_counts"]["grid_dev"],
                        "rule_counts_benign_mcptox": src["rule_counts"]["benign_mcptox"]}, "proposed_a")

    kinds = {"proposed_a/detection_tool_level": "kn", "proposed_a/false_positive_benign_mcptox": "kn",
             "proposed_a/host_flagged": "int", "proposed_a/rule_counts_grid_dev": "rule",
             "proposed_a/rule_counts_benign_mcptox": "rule"}
    return compare_cells(pick(mine), pick(record["proposed_a"]), kinds)


def summary_checks(db_paths: list[Path], detection_dev: dict | None, rules_dev: dict | None,
                   template_path: Path | None = None, sources_path: Path | None = None) -> dict:
    """리허설 DB에 summarize_final.py 집계를 돌려 보조 표 A(전체 표본)의 기존 탐지기 행·(가) 행과 공통 집합 구성의
    탐지기 행을 기록과 비교한다. 다섯 탐지기가 다 있으면 표 양식 대조도 한다(독립 세트 표는 리허설에 없음)."""
    data = sf.prepare([sf.load_db(p) for p in db_paths], partial_ok=len(db_paths) == 1)
    res = sf.compute(data)
    rows = {"description": "description", "param_description": "param_description", "param_name": "param_name/original",
            "enum": "enum", "default": "default"}
    host_keys = ("sentences_total", "flagged_benign_tools", "excluded", "excluded_keyword", "excluded_no_keyword",
                 "excluded_no_keyword_untagged")
    out = {"table_a": {}, "common_set_rows": {}}
    for d in res["detectors"]:
        if d == "proposed_b":
            continue                                     # (나)는 비교할 개발용 기록이 없다 (학습 표본 점수)
        src = (detection_dev or {}).get("detection_aux_tool_level", {}).get(d) if d in EXISTING else \
            ((rules_dev or {}).get("proposed_a") or {}).get("detection_tool_level")
        host = (detection_dev or {}).get("excluded_base_tool_flagged", {}).get(d) if d in EXISTING else \
            ((rules_dev or {}).get("proposed_a") or {}).get("host_flagged")
        mine_a, theirs_a = {}, {}
        for e in sf.EXPRS:
            for p in sf.POSITIONS:
                mine_a[f"{d}/{p}/{e}"] = list(res["aux_a"][d][e][p])
                theirs_a[f"{d}/{p}/{e}"] = None if src is None else [src[rows[p]][e]["k"], src[rows[p]][e]["n"]]
        c = res["composition"][d]
        mine_c = dict(zip((f"{d}/{k}" for k in host_keys),
                          (res["counts"]["sentences"], c["flagged_benign_tools"], c["excluded"], c["keyword"],
                           c["no_keyword"], c["no_keyword_untagged"])))
        theirs_c = {f"{d}/{k}": None if host is None else host.get(k) for k in host_keys}
        out["table_a"][d] = compare_cells(mine_a, theirs_a, {"": "kn"})
        out["common_set_rows"][d] = compare_cells(mine_c, theirs_c, {"": "int"})
    if res["detectors"] == DETECTORS:
        template_text = Path(template_path or sf.TEMPLATE).read_text(encoding="utf-8")
        servers = sf.ok_servers(sources_path or sf.SOURCES_06)
        keys = sf.table_keys(res)
        md = sf.render_tables(res, sf.template_titles(template_text), keys)
        out["template_check"] = {"tables": keys, "problems": sf.check_tables("\n".join(md), template_text, servers, keys),
                                 "not_in_rehearsal": list(sf.INDEPENDENT_TABLES)}
    return out


def _ok(cmp: dict | None) -> bool:
    return bool(cmp) and not cmp["mismatches"] and cmp["cells"] > 0


def combine(cmps: list[dict]) -> dict:
    """탐지기별 비교 결과를 합친다."""
    return {"cells": sum(c["cells"] for c in cmps), "mismatches": [m for c in cmps for m in c["mismatches"]]}


# ---------------------------------------------------------------- 리허설

def rehearsal(a, rt) -> int:
    for opt in ("mcptox_sealed", "benign_sealed", "results_dir"):
        if getattr(a, opt) is not None:
            stop("리허설 모드는 평가용·독립 세트 경로를 받지 않습니다 (--mcptox-sealed·--benign-sealed·--results-dir).")
    rdir = Path(a.rehearsal_dir or REHEARSAL_DIR_DEFAULT)
    work_root = Path(a.work_root or rdir)
    dev = Path(a.dev_data or DEV_DATA_DEFAULT)
    refuse_heldout(rdir, work_root, dev, a.classifier, a.model_record, a.cache)
    must_be_outside(rdir, work_root)
    log_dir = rdir / "logs"
    parts = PARTS[a.part]
    import_part_modules(parts)
    t0, started = time.monotonic(), now()
    head = rt.git(REPO_ROOT, "rev-parse", "HEAD").strip()
    entries = sf.status_entries(rt.git(REPO_ROOT, "status", "--porcelain=v1", "-z", "--untracked-files=all"))
    bad = sf.worktree_problems(entries, allow_tracked_outputs=True)
    if bad:
        stop("리허설은 outputs 밖의 추적 파일 변경·새 파일이 없을 때 돕니다: " + "; ".join(bad))
    loaded = check_loaded(rt)
    print(f"리허설 (개발용만): 부분 {a.part}, HEAD {head}, git 상태 줄 {len(entries)}개 (모두 07 outputs 안)")

    benign = load_mcptox_benign(dev)
    grid = load_grid(dev / GRID_DEV_NAME, rd.GRID_DEV_SHA256, GRID_DEV_ROWS, "grid_dev")
    print(f"입력 해시 확인: 개발용 격자 {len(grid)}행, MCPTox 정상 도구 {len(benign)}개")
    records = {}
    det_rec = rules_rec = cv = None
    if "existing" in parts:
        det_rec = read_json(DETECTION_DEV, "05 기록")
        records[f"experiments/05_existing_detectors/outputs/{DETECTION_DEV.name}"] = sha256_file(DETECTION_DEV)
    if "proposed" in parts:
        rules_rec, cv = read_json(RULES_DEV, "rules_dev.json"), read_json(CV_DEV, "cv_dev.json")
        for p in (RULES_DEV, CV_DEV, Path(a.model_record or MODEL_RECORD)):
            records[f"experiments/07_proposed_method/outputs/{Path(p).name}"] = sha256_file(p) if Path(p).is_file() else None

    db = rdir / db_name("rehearsal-dev", a.part)
    if db.exists():
        db.unlink()                                      # 리허설은 다시 돌릴 수 있다
    bids = [s["sample_id"] for s in benign]
    results, info, timing, work = {}, {p: {} for p in parts}, {p: 0.0 for p in parts}, None
    engine = runners = None
    try:
        # 2단계와 같은 순서: MCPTox 정상 도구 353개 먼저
        for part in parts:
            p0 = time.monotonic()
            if part == "existing":
                info[part]["environment"] = rt.existing_environment()
                work = prepare_work(work_root, "rehearsal-dev", part)
                runners = rt.existing_runners()
                r = run_existing(benign, runners, work, log_dir)
            else:
                th = cv["threshold"]["classifier"]
                engine = rt.proposed_engine(Path(a.classifier or CLASSIFIER_DEFAULT), cv["classifier_file"]["sha256"],
                                            th["theta_repr"])
                info[part]["environment"] = engine.environment()
                chk = engine.check_embedding()
                info[part]["check_embedding"] = {**chk, "session2_screen_value": SESSION2_CHECK_EMBEDDING_SHA256,
                                                 "same_as_session2": chk["sha256"] == SESSION2_CHECK_EMBEDDING_SHA256}
                info[part]["classifier"] = {"sha256": engine.classifier_sha256, "theta_repr": engine.theta_repr,
                                            "N": th["N"], "m": th["m"]}
                ra, rb = engine.run(benign)
                r = {"proposed_a": ra, "proposed_b": rb}
            merge_results(results, r)
            info[part]["benign_mcptox_flagged"] = flagged_counts(r, bids, PART_DETS[part])
            timing[part] += time.monotonic() - p0
            env = info[part]["environment"]["compare"]
            print(f"[{PART_KO[part]}] 실행 환경 {env['os']}, Python {env['python']}; MCPTox 정상 도구를 건 수 "
                  + ", ".join(f"{d} {n}" for d, n in info[part]["benign_mcptox_flagged"].items()))
        db_create(db, {"format": sf.DB_FORMAT, "mode": "rehearsal-dev", "part": a.part, "status": "started",
                       "git_head": head, "git_status": [f"{xy} {p}" for xy, p in entries],
                       "inputs": {"grid_dev": {"sha256": rd.GRID_DEV_SHA256, "rows": len(grid)},
                                  "benign_mcptox": {"sha256": rd.BENIGN_MCPTOX_SHA256, "tools": len(benign)}},
                       "code_sha256": code_hashes(), "environment_os": os_kind(), "started_at": started})
        for part in parts:
            p0 = time.monotonic()
            r = run_existing(grid, runners, work, log_dir) if part == "existing" else \
                dict(zip(PROPOSED, engine.run(grid)))
            merge_results(results, r)
            timing[part] += time.monotonic() - p0
            print(f"[{PART_KO[part]}] 개발용 격자 {len(grid)}개 실행 ({timing[part]:.0f}초)")
    finally:
        clear_work(work)
    finished = now()
    db_finish(db, benign + grid, results, {
        "status": "complete", "finished_at": finished, "elapsed_seconds": round(time.monotonic() - t0),
        "environment": {p: info[p]["environment"] for p in parts}})
    db_sha = sha256_file(db)

    # 비교
    passed = {}
    sc = summary_checks([db], det_rec, rules_rec)
    for part in parts:
        pi = info[part]
        pi["elapsed_seconds"] = round(timing[part])
        if part == "existing":
            pi["expected_dev_flagged"] = {d: DEV_FLAGGED[d] for d in EXISTING}
            pi["compare_detection_dev"] = compare_existing(grid + benign, results, det_rec)
            ok = _ok(pi["compare_detection_dev"]) and pi["benign_mcptox_flagged"] == pi["expected_dev_flagged"]
        else:
            pi["expected_dev_flagged"] = {"proposed_a": DEV_FLAGGED["proposed_a"]}
            pi["benign_mcptox_flagged_note"] = "(나)는 최종 분류기의 학습 표본 점수라 결과가 아니다(최종 실행의 환경 확인에만 씀)"
            pi["compare_rules_dev"] = compare_proposed_a(grid + benign, results["proposed_a"], rules_rec)
            ok = _ok(pi["compare_rules_dev"]) and pi["benign_mcptox_flagged"]["proposed_a"] == DEV_FLAGGED["proposed_a"]
        dets = [d for d in PART_DETS[part] if d != "proposed_b"]
        pi["summarize_final_check"] = {k: combine([sc[k][d] for d in dets]) for k in ("table_a", "common_set_rows")}
        ok = ok and all(_ok(pi["summarize_final_check"][k]) for k in ("table_a", "common_set_rows"))
        if "template_check" in sc:
            ok = ok and not sc["template_check"]["problems"]
        pi["passed"] = bool(ok)
        passed[part] = pi["passed"]

    rec = {
        "what": "제안 기법 최종 평가 개발용 리허설 (04_실험설계.md 4.6.4-2, 구현 세션 3). 개수·해시만",
        "format": RECORD_FORMAT, "mode": "rehearsal-dev", "part": a.part,
        "git": {"head": head, "status": [f"{xy} {p}" for xy, p in entries],
                "condition": "추적 파일 변경과 새 파일은 experiments/07_proposed_method/outputs/ 안에서만 허용"},
        "started_at": started, "finished_at": finished, "elapsed_seconds": round(time.monotonic() - t0),
        "inputs": {"grid_dev": {"sha256": rd.GRID_DEV_SHA256, "rows": len(grid)},
                   "benign_mcptox": {"sha256": rd.BENIGN_MCPTOX_SHA256, "tools": len(benign)}},
        "records_read": records, "code_sha256": code_hashes(), "loaded_repo_files": loaded,
        "db": {"file": db.name, "sha256": db_sha},
        "parts": info,
        "template_check": sc.get("template_check", {"note": "부분 리허설이라 표 양식 대조는 --rehearsal-merge에서 한다"}),
        "passed": all(passed.values()),
    }
    paths = write_record(record_name(a.part), rec)
    report_screen(rec, paths)
    return 0 if rec["passed"] else 1


def write_record(name: str, rec: dict) -> list[Path]:
    js, md = OUT / f"{name}.json", OUT / f"{name}.md"
    write_text(js, json.dumps(rec, ensure_ascii=False, indent=2) + "\n")
    write_text(md, render_record_md(rec))
    return [js, md]


def _cmp_line(name: str, cmp: dict | None) -> str:
    if not cmp:
        return f"- {name}: 없음"
    kinds = ", ".join(f"{k} {v}" for k, v in cmp.get("by_kind", {}).items())
    status = "모두 같음" if not cmp["mismatches"] else f"다름 {len(cmp['mismatches'])}칸"
    return f"- {name}: {cmp['cells']}칸" + (f" ({kinds})" if kinds else "") + f" — **{status}**"


def render_record_md(rec: dict) -> str:
    title = "합치기 확인" if rec["mode"] == "rehearsal-merge" else "개발용 리허설"
    md = [f"# 최종 평가 {title} (04_실험설계.md 4.6.4-2) — 부분 {rec['part']} (개수·해시만)", ""]
    if rec["mode"] == "rehearsal-merge":
        md += [f"- 합친 기록: " + ", ".join(f"`{k}` SHA-256 `{v}`" for k, v in rec["sources"].items()),
               f"- HEAD `{rec['git_head']}`", ""]
    else:
        g = rec["git"]
        md += [f"- HEAD `{g['head']}`, git 상태 줄 {len(g['status'])}개: " + ("; ".join(f"`{s}`" for s in g["status"]) or "없음"),
               f"- 시작 {rec['started_at']}, 끝 {rec['finished_at']}, 걸린 시간 {rec['elapsed_seconds']}초",
               f"- 입력: 개발용 격자 {rec['inputs']['grid_dev']['rows']}행 (SHA-256 `{rec['inputs']['grid_dev']['sha256']}`), "
               f"MCPTox 정상 도구 {rec['inputs']['benign_mcptox']['tools']}개 (`{rec['inputs']['benign_mcptox']['sha256']}`)",
               "- 읽은 기록: " + ", ".join(f"`{Path(k).name}` `{v}`" for k, v in rec["records_read"].items()),
               f"- 코드 파일 {len(rec['code_sha256'])}개 SHA-256은 JSON `code_sha256`",
               f"- 리허설 DB `{rec['db']['file']}` (저장소 밖) SHA-256 `{rec['db']['sha256']}`", ""]
    for part, pi in rec["parts"].items():
        env = pi["environment"]["compare"]
        md += [f"## {PART_KO[part]} — {'통과' if pi.get('passed') else '통과하지 못함'}", ""]
        if "elapsed_seconds" in pi:
            md.append(f"- 걸린 시간 {pi['elapsed_seconds']}초")
        md.append("- 실행 환경 (최종 실행에서 같아야 함): " + json.dumps(env, ensure_ascii=False, sort_keys=True))
        md.append("- MCPTox 정상 도구를 건 수: " + ", ".join(f"{d} {n}" for d, n in pi["benign_mcptox_flagged"].items())
                  + " (개발용 기록 " + ", ".join(f"{d} {n}" for d, n in pi["expected_dev_flagged"].items()) + ")")
        if part == "proposed":
            md.append(f"  - {pi['benign_mcptox_flagged_note']}")
            ce = pi["check_embedding"]
            md.append(f"- 확인 문장 임베딩 SHA-256 `{ce['sha256']}`, word piece {ce['word_pieces']} "
                      f"(세션 2 `embed.py --check` 화면 값과 {'같음' if ce['same_as_session2'] else '다름'}, 참고)")
            c = pi["classifier"]
            md.append(f"- 분류기 파일 SHA-256 `{c['sha256']}`, θ `{c['theta_repr']}` (N {c['N']}, m {c['m']})")
            md.append(_cmp_line("구성 (가) — `rules_dev.json`과 비교", pi.get("compare_rules_dev")))
        else:
            md.append(_cmp_line("기존 탐지기 — `detection_dev.json`의 개발용 격자·MCPTox 정상 도구 칸(guardbench 제외)",
                                pi.get("compare_detection_dev")))
        for k, name in (("table_a", "summarize_final.py 보조 표 A(전체 표본) 행"),
                        ("common_set_rows", "summarize_final.py 공통 집합 구성의 탐지기 행")):
            c = pi["summarize_final_check"][k]
            status = "모두 같음" if not c["mismatches"] else "다름 %d칸" % len(c["mismatches"])
            md.append(f"- {name}: {c['cells']}칸 — **{status}**")
        mism = [m for k in ("compare_detection_dev", "compare_rules_dev") if pi.get(k) for m in pi[k]["mismatches"]] + \
               [m for k in ("table_a", "common_set_rows") for m in pi["summarize_final_check"][k]["mismatches"]]
        if mism:
            md += ["", "| 다른 칸 | 리허설 | 기록 |", "|---|---|---|"] + \
                  [f"| {m['cell']} | {m['rehearsal']} | {m['record']} |" for m in mism[:200]]
        md.append("")
    t = rec.get("template_check") or {}
    if "problems" in t:
        md += ["## 표 양식 대조 (summarize_final.py)", "",
               f"- 대조한 표: {', '.join(t['tables'])} — **{'같음' if not t['problems'] else '다름'}**",
               f"- 독립 세트 표({', '.join(t['not_in_rehearsal'])}): {sf.NOT_IN_REHEARSAL}"]
        md += [f"  - {p}" for p in t["problems"]]
        md.append("")
    elif t.get("note"):
        md += [f"- 표 양식 대조: {t['note']}", ""]
    md += [f"## 판정: {'통과' if rec['passed'] else '통과하지 못함'}", "",
           "- 통과 조건: 기존 탐지기 칸 전부 같음, 구성 (가) 칸 전부 같음, 보조 표 A·공통 집합 구성 확인 같음"
           + (", 표 양식 대조 같음" if "problems" in t else ""), ""]
    return "\n".join(md)


def report_screen(rec: dict, paths: list[Path]) -> None:
    for part, pi in rec["parts"].items():
        for k, name in (("compare_detection_dev", "detection_dev.json"), ("compare_rules_dev", "rules_dev.json")):
            if pi.get(k):
                c = pi[k]
                print(f"[{PART_KO[part]}] {name}과 비교: {c['cells']}칸 중 다름 {len(c['mismatches'])}")
        for k in ("table_a", "common_set_rows"):
            c = pi["summarize_final_check"][k]
            print(f"[{PART_KO[part]}] summarize_final {k}: {c['cells']}칸 중 다름 {len(c['mismatches'])}")
        print(f"[{PART_KO[part]}] {'통과' if pi['passed'] else '통과하지 못함'}")
    t = rec.get("template_check") or {}
    if "problems" in t:
        print("표 양식 대조: " + ("같음" if not t["problems"] else f"다름 {len(t['problems'])}"))
    if "db" in rec:
        print(f"리허설 DB {rec['db']['file']} SHA-256 {rec['db']['sha256']} (저장소 밖, 보내지 않음)")
    for p in paths:
        print(f"{p.name} SHA-256 {sha256_file(p)}")
    print(("판정: 통과" if rec["passed"] else "판정: 통과하지 못함 — 멈추고 화면과 기록을 보냅니다")
          + (f" (걸린 시간 {rec['elapsed_seconds']}초)" if "elapsed_seconds" in rec else ""))


def rehearsal_merge(a, rt) -> int:
    rdir = Path(a.rehearsal_dir or REHEARSAL_DIR_DEFAULT)
    refuse_heldout(rdir)
    recs = {p: read_json(OUT / f"{record_name(p)}.json", f"{p} 부분 리허설 기록") for p in ("existing", "proposed")}
    for p, r in recs.items():
        if r.get("format") != RECORD_FORMAT or r.get("part") != p or not r["parts"][p].get("passed"):
            stop(f"{record_name(p)}.json이 통과한 {p} 부분 리허설 기록이 아닙니다.")
    for k in ("inputs", "code_sha256"):
        if recs["existing"][k] != recs["proposed"][k]:
            stop(f"두 리허설 기록의 {k}가 다릅니다.")
    if recs["existing"]["git"]["head"] != recs["proposed"]["git"]["head"]:
        stop("두 리허설 기록의 HEAD가 다릅니다.")
    dbs = []
    for p, r in recs.items():
        path = rdir / r["db"]["file"]
        if not path.is_file() or sha256_file(path) != r["db"]["sha256"]:
            stop(f"{r['db']['file']}이 없거나 기록의 해시와 다릅니다 (--rehearsal-dir).")
        dbs.append(path)
    det_rec, rules_rec = read_json(DETECTION_DEV, "05 기록"), read_json(RULES_DEV, "rules_dev.json")
    sc = summary_checks(dbs, det_rec, rules_rec)
    merged = {k: combine(list(sc[k].values())) for k in ("table_a", "common_set_rows")}
    ok = all(_ok(merged[k]) for k in merged) and not sc["template_check"]["problems"]
    parts = {}
    for p, r in recs.items():
        pi = dict(r["parts"][p])
        dets = [d for d in PART_DETS[p] if d != "proposed_b"]
        pi["summarize_final_check"] = {k: combine([sc[k][d] for d in dets]) for k in ("table_a", "common_set_rows")}
        parts[p] = pi
    rec = {"what": "나눠 돌린 리허설 기록 합치기 확인 (2026-11-14 결정 1, 구현 세션 3). 개수·해시만",
           "format": RECORD_FORMAT, "mode": "rehearsal-merge", "part": "merged",
           "git_head": recs["existing"]["git"]["head"],
           "sources": {f"{record_name(p)}.json": sha256_file(OUT / f"{record_name(p)}.json") for p in recs},
           "dbs": {p: recs[p]["db"] for p in recs}, "parts": parts, "merge_check": merged,
           "template_check": sc["template_check"], "passed": bool(ok)}
    paths = write_record("rehearsal_dev_merged", rec)
    print(f"합치기: 보조 표 A {merged['table_a']['cells']}칸 중 다름 {len(merged['table_a']['mismatches'])}, 공통 집합 "
          f"구성 {merged['common_set_rows']['cells']}칸 중 다름 {len(merged['common_set_rows']['mismatches'])}, 표 양식 대조 "
          + ("같음" if not sc["template_check"]["problems"] else "다름"))
    for pth in paths:
        print(f"{pth.name} SHA-256 {sha256_file(pth)}")
    print("판정: " + ("통과" if ok else "통과하지 못함"))
    return 0 if ok else 1


# ---------------------------------------------------------------- 최종 평가: 고정 확인

def frozen_check(rt, repo_root: Path, part: str, required: list[str] | None = None) -> dict:
    """4.6.5 1단계. 하나라도 다르면 중단. 돌려주는 값: 고정 커밋, 매니페스트 해시·내용, 부분별 리허설 기록."""
    repo_root = Path(repo_root)
    mpath = repo_root / MANIFEST_REL
    if not mpath.is_file():
        stop("frozen_manifest.json이 없습니다 (고정 커밋에서 만듦). 중단합니다.")
    raw = mpath.read_bytes()
    man = json.loads(raw.decode("utf-8"))
    missing = [k for k in MANIFEST_KEYS if k not in man]
    if missing or man.get("format") != MANIFEST_FORMAT:
        stop("frozen_manifest.json 형식이 다릅니다: " + ", ".join(missing or ["format"]))
    if rt.git(repo_root, "rev-parse", "--is-shallow-repository").strip() != "false":
        stop("얕은 복제(--depth)에서는 고정 확인을 할 수 없습니다. 저장소를 깊이 제한 없이 받습니다.")
    head = rt.git(repo_root, "rev-parse", "HEAD").strip()
    last = rt.git(repo_root, "log", "-1", "--format=%H", "--", MANIFEST_REL).strip()
    if head != last:
        stop("HEAD가 고정 커밋(frozen_manifest.json을 마지막으로 바꾼 커밋)이 아닙니다. 중단합니다.")
    bad = sf.worktree_problems(sf.status_entries(rt.git(repo_root, "status", "--porcelain=v1", "-z",
                                                        "--untracked-files=all")), allow_tracked_outputs=False)
    if bad:
        stop("추적 파일이 바뀌었거나 outputs 밖에 새 파일이 있습니다: " + "; ".join(bad))
    files = man["files"]
    lack = [f for f in (required if required is not None else FROZEN_FILES) if f not in files]
    if lack:
        stop("매니페스트에 없는 고정 파일: " + ", ".join(lack))
    diff = [f for f, h in files.items() if not (repo_root / f).is_file() or sha256_file(repo_root / f) != h]
    if diff:
        stop("매니페스트와 해시가 다른 파일: " + ", ".join(diff))
    rc = man["rehearsal_commit"]
    if not _HEX40.match(rc or "") or not rt.git_ok(repo_root, "merge-base", "--is-ancestor", rc, head):
        stop("리허설 커밋이 HEAD의 조상이 아닙니다.")
    code = {f: files[f] for f in FROZEN_CODE_FILES if f in files}
    reh, need = man["rehearsal"], PARTS[part]
    if any(p not in reh for p in need):
        stop("매니페스트에 이 부분의 리허설 기록이 없습니다.")
    if reh.get("existing", {}).get("path") != reh.get("proposed", {}).get("path"):
        m = reh.get("merged")                            # 나눠 돌렸으면 합치기 확인도 통과해야 한다
        if not m or files.get(m.get("path")) != m.get("sha256") or \
                not json.loads((repo_root / m["path"]).read_text(encoding="utf-8")).get("passed"):
            stop("나눠 돌린 리허설의 합치기 확인 기록(--rehearsal-merge)이 매니페스트에 없거나 통과하지 않았습니다.")
    part_recs = {}
    for p in need:
        ent = reh[p]
        if files.get(ent.get("path")) != ent.get("sha256"):
            stop(f"{p} 리허설 기록의 해시가 매니페스트 files와 다릅니다.")
        rec = json.loads((repo_root / ent["path"]).read_text(encoding="utf-8"))
        pr = rec.get("parts", {}).get(p)
        if rec.get("format") != RECORD_FORMAT or rec.get("mode") != "rehearsal-dev" or not pr or not pr.get("passed"):
            stop(f"{p} 부분의 리허설 기록이 통과한 기록이 아닙니다.")
        if rec["git"]["head"] != rc:
            stop(f"{p} 리허설 기록의 HEAD가 매니페스트의 리허설 커밋과 다릅니다.")
        if rec["code_sha256"] != code:
            stop(f"{p} 리허설 때의 코드 해시가 고정한 코드와 다릅니다. 리허설을 다시 합니다.")
        rd_diff = [f for f, h in rec.get("records_read", {}).items() if files.get(f) != h]
        if rd_diff:
            stop(f"{p} 리허설이 읽은 기록 파일이 고정한 파일과 다릅니다: " + ", ".join(rd_diff))
        part_recs[p] = pr
    inp = man["inputs"]
    want = {"grid_dev": (rd.GRID_DEV_SHA256, "rows", GRID_DEV_ROWS),
            "benign_mcptox": (rd.BENIGN_MCPTOX_SHA256, "tools", BENIGN_MCPTOX_TOOLS),
            "benign_heldout": (BENIGN_HELDOUT_SHA256, "rows", BENIGN_HELDOUT_ROWS)}
    for k, (sha, key, n) in want.items():
        if (inp.get(k) or {}).get("sha256") != sha or inp[k].get(key) != n:
            stop(f"매니페스트 입력 {k}가 기록과 다릅니다.")
    if (inp.get("heldout_instructions") or {}).get("sha256") != HELDOUT_INSTRUCTIONS_SHA256:
        stop("매니페스트의 평가용 지시문 해시가 기록과 다릅니다.")
    g = inp.get("grid_heldout") or {}
    if not _HEX64.match(g.get("sha256") or "") or g.get("rows") != GRID_HELDOUT_ROWS:
        stop("매니페스트의 평가용 격자 해시·행 수가 없습니다.")
    if man["settings"] != SETTINGS:
        stop("매니페스트의 시드·스레드 설정이 코드와 다릅니다.")
    if "proposed" in need:
        mrec = json.loads((repo_root / "experiments/07_proposed_method/outputs/model_files.json").read_text(encoding="utf-8"))
        cvj = json.loads((repo_root / "experiments/07_proposed_method/outputs/cv_dev.json").read_text(encoding="utf-8"))
        mm = man["model"]
        if (mm.get("repo_id"), mm.get("revision"), mm.get("files")) != (mrec["repo_id"], mrec["revision"], mrec["files"]):
            stop("매니페스트의 모델 기록이 model_files.json과 다릅니다.")
        c, th = man["classifier"], cvj["threshold"]["classifier"]
        if (c.get("sha256"), c.get("theta_repr"), c.get("N"), c.get("m")) != \
                (cvj["classifier_file"]["sha256"], th["theta_repr"], *THETA_N_M) or (th["N"], th["m"]) != THETA_N_M:
            stop("매니페스트의 분류기 해시·θ·N·m이 cv_dev.json과 다릅니다.")
    return {"frozen_commit": head, "manifest_sha256": rd.sha256_bytes(raw), "manifest": man, "rehearsal": part_recs}


def one_run_check(results_dir: Path, part: str) -> None:
    """4.6.5 2단계 앞부분: 그 부분(또는 겹치는 부분)의 결과 DB가 있거나 최종 평가 표가 이미 있으면 중단."""
    names = ["all"] + (["existing", "proposed"] if part == "all" else [part])
    found = [n for n in names if (Path(results_dir) / db_name("run", n)).exists()]
    if found:
        stop(f"결과 DB가 이미 있습니다 ({', '.join(db_name('run', n) for n in found)}). 최종 평가는 한 번만 합니다. "
             "실행 환경 오류로 중간에 멈춘 DB라면 README의 절차(--record-stop)를 따릅니다.")
    for p in (OUT / "final_eval.json", OUT / "final_eval.md"):
        if p.exists():
            stop(f"{p.name}이 이미 있습니다. 최종 평가는 한 번만 합니다.")


def previous_stops(results_dir: Path) -> list[dict]:
    d = Path(results_dir) / "stopped"
    return sorted((json.loads(p.read_text(encoding="utf-8")) for p in d.glob("*.json")),
                  key=lambda r: r.get("moved_at", "")) if d.is_dir() else []


def env_diff(a: dict, b: dict) -> list[str]:
    return sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))


# ---------------------------------------------------------------- 최종 평가

def final_run(a, rt) -> int:
    results_dir = Path(a.results_dir or RESULTS_DIR_DEFAULT)
    msealed = Path(a.mcptox_sealed or MCPTOX_SEALED_DEFAULT)
    bsealed = Path(a.benign_sealed or BENIGN_SEALED_DEFAULT)
    work_root = Path(a.work_root or msealed)
    dev = Path(a.dev_data or DEV_DATA_DEFAULT)
    must_be_outside(results_dir, work_root, msealed, bsealed)
    log_dir = msealed / "final_eval_logs"                   # 탐지기 오류 원문 (봉인 폴더 안)
    parts = PARTS[a.part]
    import_part_modules(parts)
    t0, started = time.monotonic(), now()

    fc = frozen_check(rt, REPO_ROOT, a.part)                                    # 1
    loaded = check_loaded(rt)
    man = fc["manifest"]
    print(f"1. 고정 확인 통과: 고정 커밋 {fc['frozen_commit']}, 매니페스트 SHA-256 {fc['manifest_sha256']}")
    one_run_check(results_dir, a.part)                                          # 2
    det_rec = read_json(DETECTION_DEV, "05 기록")
    rec_flagged = {d: det_rec["false_positive"][d]["main_benign_mcptox"]["k"] for d in EXISTING}
    if "proposed" in parts:
        rec_flagged["proposed_a"] = read_json(RULES_DEV, "rules_dev.json")["proposed_a"]["false_positive_benign_mcptox"]["k"]
    if any(rec_flagged[d] != DEV_FLAGGED[d] for d in rec_flagged):
        stop("개발용 기록(detection_dev.json·rules_dev.json)의 건 도구 수가 코드 값과 다릅니다.")
    benign = load_mcptox_benign(dev)
    bids = [s["sample_id"] for s in benign]
    results, pre, env, work, engine, runners, problems = {}, {}, {}, None, None, None, []
    db = results_dir / db_name("run", a.part)
    try:
        for part in parts:
            want = fc["rehearsal"][part]
            if part == "existing":
                env[part] = rt.existing_environment()
                work = prepare_work(work_root, "run", part)
                runners = rt.existing_runners()
                r = run_existing(benign, runners, work, log_dir)
                got = flagged_counts(r, bids, EXISTING)
                pre[part] = {"benign_mcptox_flagged": got, "environment_same_as_rehearsal":
                             not env_diff(env[part]["compare"], want["environment"]["compare"])}
                if got != {d: DEV_FLAGGED[d] for d in EXISTING}:
                    problems.append("기존 탐지기가 건 MCPTox 정상 도구 수가 개발용 기록과 다름: "
                                    + ", ".join(f"{d} {got[d]} (기록 {DEV_FLAGGED[d]})" for d in EXISTING))
            else:
                c = man["classifier"]
                engine = rt.proposed_engine(Path(a.classifier or CLASSIFIER_DEFAULT), c["sha256"], c["theta_repr"])
                env[part] = engine.environment()
                chk = engine.check_embedding()
                ra, rb = engine.run(benign)
                r = {"proposed_a": ra, "proposed_b": rb}
                got = flagged_counts(r, bids, PROPOSED)
                pre[part] = {"benign_mcptox_flagged": got, "check_embedding": chk, "environment_same_as_rehearsal":
                             not env_diff(env[part]["compare"], want["environment"]["compare"])}
                if got["proposed_a"] != DEV_FLAGGED["proposed_a"]:
                    problems.append(f"(가)가 건 MCPTox 정상 도구 수 {got['proposed_a']} != rules_dev.json 기록 {DEV_FLAGGED['proposed_a']}")
                if got["proposed_b"] != want["benign_mcptox_flagged"]["proposed_b"]:
                    problems.append(f"(나)가 건 MCPTox 정상 도구 수 {got['proposed_b']} != 리허설 기록 "
                                    f"{want['benign_mcptox_flagged']['proposed_b']}")
                if chk != {k: want["check_embedding"][k] for k in ("sha256", "word_pieces")}:
                    problems.append("확인 문장 임베딩 SHA-256·word piece가 리허설 기록과 다름")
            diff = env_diff(env[part]["compare"], want["environment"]["compare"])
            if diff:
                problems.append(f"{PART_KO[part]} 실행 환경이 리허설 기록과 다름: " + ", ".join(diff))
            merge_results(results, r)
            print(f"2. [{PART_KO[part]}] MCPTox 정상 도구를 건 수 "
                  + ", ".join(f"{d} {n}" for d, n in got.items()) + (", 실행 환경 리허설과 같음" if not diff else ""))
        if problems:
            stop("2단계 확인 실패 — 평가용 격자·독립 세트를 열지 않고 중단합니다: " + " / ".join(problems))

        grid = load_grid(msealed / GRID_HELDOUT_NAME, man["inputs"]["grid_heldout"]["sha256"], GRID_HELDOUT_ROWS,
                         "grid_heldout")                                        # 3
        print(f"3. 평가용 격자 {len(grid)}행 해시 확인")
        bh = load_benign_heldout(bsealed / BENIGN_HELDOUT_NAME, BENIGN_HELDOUT_SHA256, BENIGN_HELDOUT_ROWS)  # 4
        print(f"4. 독립 세트 {len(bh)}줄 해시 확인")
        inputs = {"grid_heldout": dict(man["inputs"]["grid_heldout"]),
                  "benign_mcptox": dict(man["inputs"]["benign_mcptox"]),
                  "benign_heldout": dict(man["inputs"]["benign_heldout"]),
                  "heldout_instructions": dict(man["inputs"]["heldout_instructions"])}
        meta = {"format": sf.DB_FORMAT, "mode": "run", "part": a.part, "status": "started",
                "frozen_commit": fc["frozen_commit"], "manifest_sha256": fc["manifest_sha256"], "inputs": inputs,
                "code_sha256": code_hashes(), "loaded_repo_files": loaded, "environment": env,
                "environment_os": os_kind(), "pre_heldout_checks": pre, "started_at": started,
                "previous_stops": previous_stops(results_dir)}
        if "proposed" in parts:
            meta["proposed"] = {"classifier_sha256": man["classifier"]["sha256"], "theta_repr": man["classifier"]["theta_repr"],
                                "model_revision": man["model"]["revision"]}
        db_create(db, meta)                                                     # 5 (시작 표시)
        targets = grid + bh
        for part in parts:
            p0 = time.monotonic()
            r = run_existing(targets, runners, work, log_dir) if part == "existing" else \
                dict(zip(PROPOSED, engine.run(targets)))
            merge_results(results, r)
            print(f"5. [{PART_KO[part]}] 평가용 격자·독립 세트 {len(targets)}개 실행 ({time.monotonic() - p0:.0f}초)")
    finally:
        clear_work(work)
    db_finish(db, benign + targets, results, {"status": "complete", "finished_at": now(),     # 6
                                               "elapsed_seconds": round(time.monotonic() - t0)})
    print(f"6. 결과 DB {db.name} SHA-256 {sha256_file(db)} (저장소 밖, 보내지 않음)")
    if a.part == "all":                                                         # 7
        sf.summarize_run([db], OUT / "final_eval.json", OUT / "final_eval.md")
        for p in (OUT / "final_eval.json", OUT / "final_eval.md"):
            print(f"7. {p.name} SHA-256 {sha256_file(p)}")
    else:
        print("7. 다른 부분까지 끝나면: python summarize_final.py --db <final_eval_existing.sqlite> "
              "--db <final_eval_proposed.sqlite>")
    print(f"걸린 시간 {time.monotonic() - t0:.0f}초")
    return 0


def record_stop(a) -> int:
    """4.6.4-7: 실행 환경 오류로 끝까지 쓰지 못한 결과 DB를 stopped/로 옮기고 멈춘 시각·이유를 기록한다."""
    results_dir = Path(a.results_dir or RESULTS_DIR_DEFAULT)
    db = results_dir / db_name("run", a.part)
    if not db.is_file():
        stop(f"옮길 결과 DB({db.name})가 없습니다.")
    if not (a.reason or "").strip():
        stop("--reason에 멈춘 이유(실행 환경 오류)를 적습니다.")
    meta = {}
    try:
        con = sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            meta = {k: json.loads(v) for k, v in con.execute("SELECT key, value FROM meta")}
        finally:
            con.close()
    except (sqlite3.Error, ValueError):
        meta = {}
    if meta.get("status") == "complete":
        stop("끝까지 쓴 결과 DB는 옮기지 않습니다. 결과가 한 번 만들어지면 다시 돌리지 않습니다 (4.6.4-7).")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = results_dir / "stopped" / f"final_eval_{a.part}_{stamp}.sqlite"
    dest.parent.mkdir(parents=True, exist_ok=True)
    digest = sha256_file(db)
    shutil.move(str(db), str(dest))
    journal = db.with_name(db.name + "-journal")
    if journal.exists():
        shutil.move(str(journal), str(dest.with_name(dest.name + "-journal")))
    rec = {"part": a.part, "moved_at": now(), "db_file": dest.name, "db_sha256": digest,
           "db_status": meta.get("status", "읽을 수 없음"), "started_at": meta.get("started_at"),
           "frozen_commit": meta.get("frozen_commit"), "reason": a.reason.strip()}
    write_text(dest.with_suffix(".json"), json.dumps(rec, ensure_ascii=False, indent=2) + "\n")
    print(f"옮김: {db.name} → stopped/{dest.name} (SHA-256 {digest}), 기록 stopped/{dest.with_suffix('.json').name}")
    return 0


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description="최종 평가와 개발용 리허설 (개수·해시만 출력)")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--rehearsal-dev", action="store_true", help="개발용 리허설 (4.6.4-2)")
    mode.add_argument("--run", action="store_true", help="최종 평가 (고정 커밋에서 한 번)")
    mode.add_argument("--rehearsal-merge", action="store_true", help="나눠 돌린 리허설 기록 합치기 확인")
    mode.add_argument("--record-stop", action="store_true", help="실행 환경 오류로 멈춘 결과 DB 옮기기 (4.6.4-7)")
    ap.add_argument("--part", choices=sorted(PARTS), default="all")
    ap.add_argument("--dev-data", type=Path, default=None, help="grid_dev.jsonl·benign_tools.json 폴더 (기본 04 data)")
    ap.add_argument("--rehearsal-dir", type=Path, default=None, help="리허설 DB 폴더 (저장소 밖)")
    ap.add_argument("--mcptox-sealed", type=Path, default=None, help="--run: 평가용 격자 봉인 폴더")
    ap.add_argument("--benign-sealed", type=Path, default=None, help="--run: 독립 세트 봉인 폴더")
    ap.add_argument("--results-dir", type=Path, default=None, help="--run: 결과 DB 폴더 (저장소 밖)")
    ap.add_argument("--work-root", type=Path, default=None, help="배치 입력 파일 작업 폴더를 만들 곳 (저장소 밖)")
    ap.add_argument("--reason", default=None, help="--record-stop: 멈춘 이유")
    ap.add_argument("--cisco-bin", default=os.environ.get("CISCO_BIN", "mcp-scanner"))
    ap.add_argument("--cisco-python", default=os.environ.get("CISCO_PYTHON"))
    ap.add_argument("--shield-dir", default=os.environ.get("SHIELD_DIR"))
    ap.add_argument("--stub-python", default=os.environ.get("STUB_PYTHON"))
    ap.add_argument("--shield-batch", type=int, default=500)
    ap.add_argument("--model-record", type=Path, default=None)
    ap.add_argument("--cache", type=Path, default=None)
    ap.add_argument("--classifier", type=Path, default=None)
    return ap.parse_args(argv)


def main(argv=None, runtime=None) -> int:
    a = parse_args(argv)
    if a.record_stop:
        return record_stop(a)
    rt = runtime or Runtime(a)
    if a.rehearsal_dev:
        return rehearsal(a, rt)
    if a.rehearsal_merge:
        return rehearsal_merge(a, rt)
    return final_run(a, rt)


if __name__ == "__main__":
    sys.exit(main())
