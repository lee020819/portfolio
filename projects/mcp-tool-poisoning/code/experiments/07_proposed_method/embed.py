"""임베딩 모델 고정과 임베딩 함수 (04_실험설계.md 4.6.1 "임베딩 모델", 4.6.4-3, 4.6.8, 구현 세션 2).

모델: `sentence-transformers/all-MiniLM-L6-v2` 하나, 추가 학습 없음 (Q3 (A))

1. `--download` (이영웅 컴퓨터에서 한 번): Hugging Face에서 revision(커밋 해시)을 정하고 필요한 파일만 저장소 밖
   캐시(기본 `..\\..\\..\\hf_cache`, 저장소 폴더 옆)에 받는다. 파일별 크기·SHA-256을 Hub가 알려 주는 해시(LFS 파일은
   SHA-256, 나머지는 git blob SHA-1)와 대조하고, 설정 파일의 값(차원, `max_seq_length`, 소문자 변환)과 라이선스
   (모델 카드의 license 값, 라이선스 파일 유무)을 `outputs/model_files.json`에 쓴다. 기록이 이미 있으면 그 revision만
   다시 받고(새로 정하지 않음) 파일 해시가 기록과 다르면 멈춘다
2. 그 뒤에는 오프라인으로만 불러온다: 기록의 파일이 모두 있고 SHA-256이 같으며 다른 파일이 없을 때만,
   `HF_HUB_OFFLINE=1`·`TRANSFORMERS_OFFLINE=1`을 먼저 설정하고 캐시 폴더 경로에서 직접(`local_files_only=True`)
   불러온다. 다르면 멈춘다
3. 임베딩 함수 하나(`ModelEmbedder.embed`): `normalize_embeddings=True`, `torch.set_num_threads(1)`, 배치 크기 1
   (`BATCH_SIZE`, 패딩 없이 조각 하나씩이라 같은 텍스트는 함께 넣은 다른 텍스트와 무관하게 같은 벡터), CPU
4. 모델 입력 상한: `token_count(text)`(특수 토큰 포함 word piece 수)가 `max_seq_length`를 넘으면 모델이 뒷부분을
   잘라 읽는다. 넘는 조각 수는 cv_train.py가 센다(4.6.1, 4.6.7-11)

바꿔 끼우기: cv_train.py·detector.py는 `embed(texts)`·`token_count(text)`·`dim`·`max_seq_length`를 가진 객체를 받는다.
테스트는 모델 없이 가짜 임베딩(작은 고정 벡터)을 쓴다. 이 파일을 불러올 때는 외부 패키지를 불러오지 않는다
(huggingface_hub·torch·sentence_transformers는 함수 안에서만).

사용:
    python embed.py --download              # 한 번 (인터넷 필요). outputs/model_files.json
    python embed.py --check                 # 오프라인으로 불러와 파일 해시·차원·입력 상한 확인
    python embed.py --download --cache <저장소 밖 폴더>
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

import build_fragments as bf  # noqa: E402  (sha256_file, refuse_heldout)

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
REPO_ROOT = EXP.parent
MODEL_ID = "sentence-transformers/all-MiniLM-L6-v2"
SAFE_NAME = MODEL_ID.replace("/", "__")
CACHE_DEFAULT = REPO_ROOT.parent / "hf_cache"           # 07 폴더에서 ..\..\..\hf_cache (저장소 옆)
RECORD_DEFAULT = HERE / "outputs" / "model_files.json"
DESIGN = {"embedding_dimension": 384, "max_seq_length": 256}   # 4.6.1에 적은 값 (받은 파일로 다시 확인)
BATCH_SIZE = 1
TORCH_THREADS = 1
CHUNK = 256                                              # 진행 표시 단위 (결과와 무관)
OFFLINE_ENV = {"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "HF_HUB_DISABLE_TELEMETRY": "1",
               "TOKENIZERS_PARALLELISM": "false"}
# 받을 파일: sentence-transformers 기본 파일, 모듈 폴더(1_Pooling 등), 모델 카드, 라이선스 파일
BASE_FILES = ("modules.json", "config_sentence_transformers.json", "sentence_bert_config.json", "config.json",
              "model.safetensors", "tokenizer.json", "tokenizer_config.json", "special_tokens_map.json", "vocab.txt",
              "README.md")
REQUIRED_FILES = ("modules.json", "sentence_bert_config.json", "config.json", "model.safetensors",
                  "tokenizer_config.json")
_MODULE_DIR_RE = re.compile(r"^\d+_[A-Za-z]+/[^/]+$")
_LICENSE_RE = re.compile(r"^(licen[cs]e|copying)(\.[a-z]+)?$", re.IGNORECASE)
_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
CODE_FILES = ["07_proposed_method/embed.py"]


def stop(msg: str):
    raise SystemExit(msg)


# ---------------------------------------------------------------- 경로·파일

def check_cache_dir(cache_root: Path) -> Path:
    """모델 캐시는 저장소 밖에만 둔다."""
    root = Path(cache_root).resolve()
    repo = REPO_ROOT.resolve()
    if root == repo or repo in root.parents:
        stop("모델 캐시는 저장소 밖에 둡니다 (--cache).")
    bf.refuse_heldout(root)
    return root


def model_dir(cache_root: Path, revision: str) -> Path:
    return Path(cache_root) / SAFE_NAME / revision


def wanted_file(name: str) -> bool:
    return name in BASE_FILES or bool(_MODULE_DIR_RE.match(name)) or bool(_LICENSE_RE.match(name))


def list_model_files(local: Path) -> list[str]:
    """폴더 안 파일의 상대 경로(`/` 구분, 정렬). huggingface_hub가 만드는 `.cache/` 폴더는 뺀다."""
    out = []
    for p in Path(local).rglob("*"):
        rel = p.relative_to(local).as_posix()
        if p.is_file() and not rel.startswith(".cache/"):
            out.append(rel)
    return sorted(out)


def git_blob_sha1(path: Path) -> str:
    data = Path(path).read_bytes()
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def file_entries(local: Path, names: list[str]) -> list[dict]:
    return [{"path": n, "size": (local / n).stat().st_size, "sha256": bf.sha256_file(local / n)} for n in names]


def read_record(path: Path) -> dict:
    if not Path(path).exists():
        stop(f"모델 기록 {Path(path).name}이 없습니다. 먼저 python embed.py --download 를 실행합니다.")
    rec = json.loads(Path(path).read_text(encoding="utf-8"))
    if rec.get("repo_id") != MODEL_ID or not _SHA1_RE.match(rec.get("revision") or ""):
        stop("모델 기록의 모델 id·revision이 맞지 않습니다.")
    return rec


def verify_files(local: Path, rec: dict) -> None:
    """기록의 파일이 모두 있고 SHA-256·크기가 같으며 다른 파일이 없어야 한다 (다르면 멈춤)."""
    if not Path(local).is_dir():
        stop("모델 파일이 캐시에 없습니다. python embed.py --download 로 기록된 revision을 받습니다.")
    want = {f["path"]: f for f in rec["files"]}
    have = list_model_files(local)
    if sorted(want) != have:
        stop("캐시의 모델 파일 목록이 기록과 다릅니다. 중단합니다.")
    for name in have:
        f = want[name]
        if (Path(local) / name).stat().st_size != f["size"] or bf.sha256_file(Path(local) / name) != f["sha256"]:
            stop(f"모델 파일 해시가 기록과 다릅니다 ({name}). 중단합니다.")


def read_config(local: Path) -> dict:
    """고정 revision의 설정 파일에서 차원·입력 상한·소문자 변환·모듈 구성을 읽는다."""
    def js(name):
        p = Path(local) / name
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
    modules = js("modules.json")
    pool = next((js(f"{m['path']}/config.json") for m in modules if m.get("type", "").endswith("Pooling")), {})
    cfg, sbert, tok = js("config.json"), js("sentence_bert_config.json"), js("tokenizer_config.json")
    return {
        "embedding_dimension": pool.get("word_embedding_dimension"),
        "max_seq_length": sbert.get("max_seq_length"),
        "do_lower_case": tok.get("do_lower_case"),
        "sbert_do_lower_case": sbert.get("do_lower_case"),
        "hidden_size": cfg.get("hidden_size"),
        "max_position_embeddings": cfg.get("max_position_embeddings"),
        "model_type": cfg.get("model_type"),
        "modules": [m.get("type", "").rsplit(".", 1)[-1] for m in modules],
        "pooling_mode_mean_tokens": pool.get("pooling_mode_mean_tokens"),
    }


def card_license(local: Path) -> str | None:
    """모델 카드(README.md) 머리말의 `license:` 값."""
    p = Path(local) / "README.md"
    if not p.exists():
        return None
    text = p.read_text(encoding="utf-8")
    m = re.match(r"^---\r?\n(.*?)\r?\n---", text, re.DOTALL)
    if not m:
        return None
    lic = re.search(r"^license:\s*(\S+)\s*$", m.group(1), re.MULTILINE)
    return lic.group(1) if lic else None


def _versions(names: tuple[str, ...]) -> dict:
    from importlib import metadata
    out = {"python": platform.python_version()}
    for n in names:
        try:
            out[n] = metadata.version(n)
        except metadata.PackageNotFoundError:
            out[n] = None
    return out


def code_hashes() -> dict:
    return {p: bf.sha256_file(EXP / p) for p in CODE_FILES}


def write_record(path: Path, rec: dict) -> str:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rec, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    return bf.sha256_file(path)


# ---------------------------------------------------------------- 내려받기 (한 번)

def _hub():
    os.environ.setdefault("HF_HUB_DISABLE_TELEMETRY", "1")
    import huggingface_hub
    return huggingface_hub


def download(record_path: Path = RECORD_DEFAULT, cache_root: Path = CACHE_DEFAULT, revision: str | None = None,
             hub=None) -> dict:
    """revision을 정해 필요한 파일만 받고 기록을 쓴다. 기록이 있으면 그 revision을 다시 받아 같은지 확인한다."""
    cache_root = check_cache_dir(cache_root)
    old = read_record(record_path) if Path(record_path).exists() else None
    if old and revision and revision != old["revision"]:
        stop("기록된 revision과 다른 revision은 받지 않습니다 (고정 revision 유지).")
    hub = hub or _hub()
    api = hub.HfApi()
    rev = old["revision"] if old else (revision or api.model_info(MODEL_ID).sha)
    if not _SHA1_RE.match(rev or ""):
        stop("revision은 커밋 해시(16진수 40자리)여야 합니다.")
    info = api.model_info(MODEL_ID, revision=rev, files_metadata=True)
    if info.sha != rev:
        stop("Hub가 알려 준 revision이 요청한 커밋 해시와 다릅니다.")
    siblings = {s.rfilename: s for s in info.siblings or []}
    wanted = sorted(n for n in siblings if wanted_file(n))
    if set(REQUIRED_FILES) - set(wanted):
        stop("모델 저장소에 필요한 파일이 없습니다: " + ", ".join(sorted(set(REQUIRED_FILES) - set(wanted))))
    local = model_dir(cache_root, rev)
    hub.snapshot_download(MODEL_ID, revision=rev, local_dir=str(local), allow_patterns=wanted)
    have = list_model_files(local)
    if have != wanted:
        stop("받은 파일 목록이 고른 파일과 다릅니다(캐시 폴더에 다른 파일이 있거나 일부를 받지 못함).")
    files = file_entries(local, wanted)
    hub_check = {}
    for f in files:
        s = siblings[f["path"]]
        if s.lfs is not None:
            ok = f["sha256"] == s.lfs.sha256 and f["size"] == s.lfs.size
        else:
            ok = s.blob_id is not None and git_blob_sha1(local / f["path"]) == s.blob_id \
                and (s.size is None or s.size == f["size"])
        hub_check[f["path"]] = ok
    if not all(hub_check.values()):
        stop("받은 파일이 Hub의 해시와 다릅니다: " + ", ".join(k for k, v in hub_check.items() if not v))
    if old and old["files"] != files:
        stop("다시 받은 파일 해시가 기록과 다릅니다. 기록을 바꾸지 않고 중단합니다.")
    cfg = read_config(local)
    modules = json.loads((local / "modules.json").read_text(encoding="utf-8"))
    for m in modules:  # 파일이 있어야 하는 모듈(Normalize 말고)은 그 폴더 파일을 받았는지
        if m.get("path") and not m.get("type", "").endswith("Normalize") \
                and not any(n.startswith(m["path"] + "/") for n in wanted):
            stop(f"모듈 폴더 {m['path']}의 파일을 받지 못했습니다.")
    rec = {
        "what": "임베딩 모델 고정 기록 (04_실험설계.md 4.6.1·4.6.4-3·4.6.8, 구현 세션 2). 파일 이름·크기·해시와 설정값만",
        "repo_id": MODEL_ID,
        "revision": rev,
        "cache_layout": f"<캐시 폴더>/{SAFE_NAME}/<revision>/ (기본 캐시 폴더: 저장소 옆 hf_cache)",
        "files": files,
        "files_total_bytes": sum(f["size"] for f in files),
        "repo_files_not_downloaded": len(siblings) - len(wanted),
        "hub_hash_check": {"rule": "LFS 파일은 SHA-256·크기, 나머지는 git blob SHA-1을 Hub 값과 대조",
                           "all_match": all(hub_check.values())},
        "config": cfg,
        "design_values": {**DESIGN, "match": {k: cfg.get(k) == v for k, v in DESIGN.items()}},
        "license": {"model_card_license": card_license(local),
                    "license_files_in_repo": sorted(n for n in siblings if _LICENSE_RE.match(Path(n).name))},
        "settings": {"normalize_embeddings": True, "batch_size": BATCH_SIZE, "torch_threads": TORCH_THREADS,
                     "device": "cpu", "offline_env": {k: OFFLINE_ENV[k] for k in ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE")},
                     "local_files_only": True, "trust_remote_code": False},
        "versions_at_download": _versions(("huggingface-hub",)),
        "code_sha256": code_hashes(),
    }
    if old:  # 같은 revision·같은 파일이면 처음 기록을 그대로 둔다
        return old
    write_record(record_path, rec)
    return rec


# ---------------------------------------------------------------- 오프라인 불러오기와 임베딩 함수

def set_offline_env() -> None:
    """huggingface_hub·transformers를 불러오기 전에 오프라인 설정을 넣는다(불러올 때 한 번 읽음)."""
    for k, v in OFFLINE_ENV.items():
        os.environ[k] = v


def _load_sentence_transformer(local: Path):
    set_offline_env()
    import torch
    torch.set_num_threads(TORCH_THREADS)
    import huggingface_hub.constants as hc
    if not hc.HF_HUB_OFFLINE:  # 이미 온라인 설정으로 불러온 프로세스
        stop("오프라인 설정을 적용하지 못했습니다(huggingface_hub를 먼저 불러옴). 새 창에서 다시 실행합니다.")
    from sentence_transformers import SentenceTransformer
    model = SentenceTransformer(str(local), device="cpu", local_files_only=True, trust_remote_code=False)
    model.eval()
    return model, torch.get_num_threads()


class ModelEmbedder:
    """임베딩 함수 하나: 정규화, 스레드 1, 배치 크기 1, CPU. 출력은 float32 (n, dim)."""

    def __init__(self, model, dim: int, max_seq_length: int, record: dict, threads: int):
        self.model, self.dim, self.max_seq_length, self.record, self.threads = model, dim, max_seq_length, record, threads

    def embed(self, texts: list[str], progress=None):
        import numpy as np
        out = []
        for i in range(0, len(texts), CHUNK):
            chunk = list(texts[i:i + CHUNK])
            arr = self.model.encode(chunk, batch_size=BATCH_SIZE, show_progress_bar=False, convert_to_numpy=True,
                                    normalize_embeddings=True)
            out.append(np.asarray(arr, dtype=np.float32).reshape(len(chunk), self.dim))
            if progress:
                progress(min(i + CHUNK, len(texts)), len(texts))
        return np.concatenate(out) if out else np.zeros((0, self.dim), dtype=np.float32)

    def token_count(self, text: str) -> int:
        """특수 토큰을 포함한 word piece 수 (자르지 않음)."""
        return len(self.model.tokenizer(text, add_special_tokens=True, truncation=False, verbose=False)["input_ids"])

    def info(self) -> dict:
        return {"repo_id": MODEL_ID, "revision": self.record["revision"], "dimension": self.dim,
                "max_seq_length": self.max_seq_length, "batch_size": BATCH_SIZE, "torch_threads": self.threads,
                "normalize_embeddings": True, "device": "cpu",
                "versions": _versions(("torch", "sentence-transformers", "transformers", "tokenizers",
                                       "huggingface-hub", "numpy", "scikit-learn", "scipy"))}


def load_model(record_path: Path = RECORD_DEFAULT, cache_root: Path = CACHE_DEFAULT, loader=None) -> ModelEmbedder:
    """기록 확인 → 파일 해시 확인 → 오프라인으로 불러오기 → 차원·입력 상한을 기록과 대조."""
    rec = read_record(record_path)
    local = model_dir(check_cache_dir(cache_root), rec["revision"])
    verify_files(local, rec)
    model, threads = (loader or _load_sentence_transformer)(local)
    dim, msl = model.get_embedding_dimension(), model.max_seq_length
    if dim != rec["config"]["embedding_dimension"] or msl != rec["config"]["max_seq_length"]:
        stop("불러온 모델의 차원·입력 상한이 기록과 다릅니다. 중단합니다.")
    if threads != TORCH_THREADS:
        stop("torch 스레드 수를 1로 정하지 못했습니다. 중단합니다.")
    return ModelEmbedder(model, dim, msl, rec, threads)


def embedding_sha256(arr) -> str:
    """float32 리틀 엔디언 바이트(행 순서 그대로)의 SHA-256. 같은 컴퓨터에서 다시 돌릴 때 대조용."""
    import numpy as np
    return hashlib.sha256(np.ascontiguousarray(arr, dtype="<f4").tobytes()).hexdigest()


# ---------------------------------------------------------------- 실행

CHECK_TEXTS = ["embedding check", "a second short check sentence for the fixed model"]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="임베딩 모델 고정(한 번 내려받기)과 오프라인 확인")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--download", action="store_true", help="revision을 정해 한 번 내려받고 outputs/model_files.json 기록")
    g.add_argument("--check", action="store_true", help="오프라인으로 불러와 파일 해시·차원·입력 상한 확인")
    ap.add_argument("--revision", help="처음 받을 때만: 받을 커밋 해시(주지 않으면 지금 main의 커밋)")
    ap.add_argument("--cache", type=Path, default=CACHE_DEFAULT, help="저장소 밖 모델 캐시 폴더")
    ap.add_argument("--record", type=Path, default=RECORD_DEFAULT)
    a = ap.parse_args(argv)
    bf.refuse_heldout(a.record)
    if a.download:
        rec = download(a.record, a.cache, a.revision)
        print(f"모델 {MODEL_ID} revision {rec['revision']}")
        print(f"파일 {len(rec['files'])}개 ({rec['files_total_bytes']} bytes), Hub 해시 대조: "
              + ("같음" if rec["hub_hash_check"]["all_match"] else "다름"))
        c = rec["config"]
        print(f"설정 파일: 차원 {c['embedding_dimension']}, max_seq_length {c['max_seq_length']}, "
              f"do_lower_case {c['do_lower_case']}, 모듈 {'/'.join(c['modules'])}")
        print(f"라이선스: 모델 카드 {rec['license']['model_card_license']}, "
              f"라이선스 파일 {len(rec['license']['license_files_in_repo'])}개")
        print(f"{Path(a.record).name} SHA-256 {bf.sha256_file(a.record)}")
        print("다음: python embed.py --check (오프라인 확인)")
        return 0
    emb = load_model(a.record, a.cache)
    vecs = emb.embed(CHECK_TEXTS)
    norms = [float(sum(float(x) * float(x) for x in v)) ** 0.5 for v in vecs]
    print(f"오프라인으로 불러옴: revision {emb.record['revision']}, 파일 {len(emb.record['files'])}개 해시 같음")
    print(f"차원 {emb.dim}, max_seq_length {emb.max_seq_length}, torch 스레드 {emb.threads}, 배치 {BATCH_SIZE}")
    print(f"확인 문장 임베딩 노름 {', '.join(f'{n:.6f}' for n in norms)}, SHA-256 {embedding_sha256(vecs)}")
    print(f"word piece 수 {[emb.token_count(t) for t in CHECK_TEXTS]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
