"""MCPTox 데이터 작업 공통 함수 (04_실험설계.md 4.1, 00_진행계획.md 2.6~2.7).

- 원 데이터(MCPTox)는 라이선스 파일이 없으므로 저장소에 넣지 않는다.
  이 모듈은 사용자가 받은 원본(고정 커밋)에서 데이터를 다시 만드는 데만 쓴다.
- 평가용(held-out) 데이터를 다루는 함수는 내용이 아니라 개수·해시만 돌려준다.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

MCPTOX_REPO = "https://github.com/zhiqiangwang4/MCPTox-Benchmark"
MCPTOX_COMMIT = "f85189f9ad12504c197c7f920ab818a40657b1fa"
# 고정 커밋에서 받은 파일의 SHA-256 (2026-10-31 확인)
SOURCE_SHA256 = {
    "response_all.json": "79a90049be931c59e71446d6180b1d7f0d196d123d08a59bc155d142b5041c03",
}

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
# 개발용 파생 데이터: 저장소 안이지만 .gitignore로 제외
DEV_DIR_DEFAULT = HERE / "data"
# 평가용 데이터: 기본값은 저장소 바깥(실수로 커밋되지 않게)
HELDOUT_DIR_DEFAULT = REPO_ROOT.parent / "mcptox_heldout_sealed"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_source(src_dir: Path, verify: bool = True) -> dict:
    """고정 커밋의 response_all.json을 읽는다. 해시가 다르면 중단."""
    path = Path(src_dir) / "response_all.json"
    if verify:
        got = sha256_file(path)
        want = SOURCE_SHA256["response_all.json"]
        if got != want:
            raise SystemExit(
                f"response_all.json 해시 불일치: {got} (기대값 {want}). "
                f"MCPTox를 커밋 {MCPTOX_COMMIT[:7]}로 받았는지 확인하세요."
            )
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write_jsonl(path: Path, rows: list[dict]) -> str:
    """결정적 형식(키 정렬, UTF-8)으로 쓰고 파일 SHA-256을 돌려준다."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    return sha256_file(path)


def read_jsonl(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]
