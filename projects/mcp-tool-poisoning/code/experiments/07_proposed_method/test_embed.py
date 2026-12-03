"""embed.py 테스트 (구현 세션 2). 모델·인터넷 없이 가짜 Hub·가짜 모델 파일·가짜 모듈만 쓴다.

- 내려받기: revision(커밋 해시)·파일별 SHA-256·설정값·라이선스 기록, 고른 파일만 받음, Hub 해시와 다르면 멈춤,
  기록이 있으면 같은 revision만 받고 기록을 바꾸지 않음, 기록에 절대 경로 없음
- 불러오기: 파일 해시가 다르거나 빠지거나 다른 파일이 있으면 멈춤, 오프라인 설정을 패키지를 불러오기 전에 넣음,
  CPU·local_files_only·trust_remote_code 없음·torch 스레드 1, 차원·입력 상한이 기록과 다르면 멈춤
- 임베딩 함수: normalize_embeddings=True, 배치 크기 1, 결과 float32 (numpy가 없으면 해당 테스트만 건너뜀)
- 캐시는 저장소 밖, heldout 경로 거부

    python -m unittest test_embed.py
"""
import hashlib
import importlib.abc
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import embed as E

try:
    import numpy as np
except ImportError:  # 잠금 파일 가상환경 밖
    np = None

REV = "0123456789abcdef0123456789abcdef01234567"
FILES = {
    "modules.json": json.dumps([
        {"idx": 0, "name": "0", "path": "", "type": "sentence_transformers.models.Transformer"},
        {"idx": 1, "name": "1", "path": "1_Pooling", "type": "sentence_transformers.models.Pooling"},
        {"idx": 2, "name": "2", "path": "2_Normalize", "type": "sentence_transformers.models.Normalize"}]),
    "config_sentence_transformers.json": "{}",
    "sentence_bert_config.json": json.dumps({"max_seq_length": 256, "do_lower_case": False}),
    "config.json": json.dumps({"model_type": "bert", "hidden_size": 384, "max_position_embeddings": 512}),
    "model.safetensors": "fake weights " * 50,
    "tokenizer.json": "{}", "tokenizer_config.json": json.dumps({"do_lower_case": True}),
    "special_tokens_map.json": "{}", "vocab.txt": "[PAD]\n[UNK]\n",
    "1_Pooling/config.json": json.dumps({"word_embedding_dimension": 384, "pooling_mode_mean_tokens": True}),
    "README.md": "---\nlicense: apache-2.0\nlanguage: en\n---\n# card\n",
    # 받지 않을 파일
    "pytorch_model.bin": "x", "onnx/model.onnx": "x", "openvino/openvino_model.xml": "x", ".gitattributes": "x",
    "train_script.py": "x", "data_config.json": "{}",
}
LFS = {"model.safetensors", "pytorch_model.bin", "onnx/model.onnx"}


def blob_sha1(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


class FakeHub:
    """huggingface_hub 대신: model_info와 snapshot_download(고른 파일만 local_dir에 씀)."""

    def __init__(self, files=FILES, rev=REV, corrupt=None):
        self.files, self.rev, self.corrupt, self.calls = files, rev, corrupt, []
        hub = self

        class HfApi:
            def model_info(self, repo_id, revision=None, files_metadata=False):
                hub.calls.append(("model_info", repo_id, revision, files_metadata))
                sib = []
                for name, text in hub.files.items():
                    data = text.encode("utf-8")
                    lfs = SimpleNamespace(sha256=hashlib.sha256(data).hexdigest(), size=len(data)) \
                        if name in LFS else None
                    sib.append(SimpleNamespace(rfilename=name, size=len(data), lfs=lfs,
                                               blob_id=None if lfs else blob_sha1(data)))
                return SimpleNamespace(sha=hub.rev, siblings=sib)
        self.HfApi = HfApi

    def snapshot_download(self, repo_id, revision, local_dir, allow_patterns):
        self.calls.append(("snapshot_download", repo_id, revision, tuple(allow_patterns)))
        for name in allow_patterns:
            p = Path(local_dir) / name
            p.parent.mkdir(parents=True, exist_ok=True)
            text = self.files[name] + ("!" if self.corrupt == name else "")
            p.write_bytes(text.encode("utf-8"))
        meta = Path(local_dir) / ".cache" / "huggingface" / "download"
        meta.mkdir(parents=True, exist_ok=True)
        (meta / "x.metadata").write_text("meta", encoding="utf-8")
        return str(local_dir)


class TmpCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.cache = self.tmp / "hf_cache"
        self.record = self.tmp / "outputs" / "model_files.json"

    def tearDown(self):
        self._tmp.cleanup()

    def download(self, **kw):
        return E.download(self.record, self.cache, hub=kw.pop("hub", FakeHub()), **kw)


class TestDownload(TmpCase):
    def test_records_revision_hashes_config_license(self):
        hub = FakeHub()
        rec = self.download(hub=hub)
        self.assertEqual(rec["revision"], REV)
        self.assertEqual(hub.calls[0], ("model_info", E.MODEL_ID, None, False))       # main의 커밋을 정함
        self.assertEqual(hub.calls[1][2:], (REV, True))                                # 그 커밋의 파일 정보
        want = sorted(n for n in FILES if E.wanted_file(n))
        self.assertEqual([f["path"] for f in rec["files"]], want)
        for skipped in ("pytorch_model.bin", "onnx/model.onnx", "openvino/openvino_model.xml", ".gitattributes",
                        "train_script.py", "data_config.json"):
            self.assertNotIn(skipped, want)
        local = E.model_dir(self.cache, REV)
        for f in rec["files"]:
            self.assertEqual(f["sha256"], hashlib.sha256((local / f["path"]).read_bytes()).hexdigest())
        self.assertTrue(rec["hub_hash_check"]["all_match"])
        self.assertEqual((rec["config"]["embedding_dimension"], rec["config"]["max_seq_length"],
                          rec["config"]["do_lower_case"]), (384, 256, True))
        self.assertEqual(rec["config"]["modules"], ["Transformer", "Pooling", "Normalize"])
        self.assertEqual(rec["design_values"]["match"], {"embedding_dimension": True, "max_seq_length": True})
        self.assertEqual(rec["license"], {"model_card_license": "apache-2.0", "license_files_in_repo": []})
        self.assertEqual(rec["settings"]["batch_size"], 1)
        text = self.record.read_text(encoding="utf-8")
        self.assertEqual(json.loads(text), rec)
        self.assertNotIn(str(self.tmp), text)                                          # 절대 경로 없음
        self.assertNotIn(b"\r", self.record.read_bytes())

    def test_second_download_keeps_record_and_revision(self):
        self.download()
        before = self.record.read_bytes()
        again = FakeHub()
        self.download(hub=again)                          # 기록이 있으면 main을 묻지 않고 기록된 revision만
        self.assertEqual(again.calls[0], ("model_info", E.MODEL_ID, REV, True))
        self.assertEqual(self.record.read_bytes(), before)
        other = FakeHub(rev="f" * 40)
        with self.assertRaises(SystemExit):
            self.download(hub=other, revision="f" * 40)   # 다른 revision은 받지 않음
        self.assertEqual(other.calls, [])
        self.assertEqual(self.record.read_bytes(), before)

    def test_stops_on_hub_hash_mismatch(self):
        for name in ("model.safetensors", "config.json"):    # LFS 파일, 일반 파일
            with self.subTest(name=name), self.assertRaises(SystemExit) as cm:
                E.download(self.tmp / name / "rec.json", self.tmp / name / "cache", hub=FakeHub(corrupt=name))
            self.assertIn("Hub", str(cm.exception))
            self.assertFalse((self.tmp / name / "rec.json").exists())

    def test_stops_when_revision_is_not_commit_hash(self):
        with self.assertRaises(SystemExit):
            self.download(hub=FakeHub(rev="main"))

    def test_stops_when_required_file_missing(self):
        files = {k: v for k, v in FILES.items() if k != "model.safetensors"}
        with self.assertRaises(SystemExit) as cm:
            self.download(hub=FakeHub(files=files))
        self.assertIn("model.safetensors", str(cm.exception))


class TestVerifyAndLoad(TmpCase):
    def setUp(self):
        super().setUp()
        self.rec = self.download()
        self.local = E.model_dir(self.cache, REV)

    def test_verify_ok_and_ignores_hub_cache_folder(self):
        E.verify_files(self.local, self.rec)

    def test_verify_stops_on_changed_missing_or_extra_file(self):
        p = self.local / "model.safetensors"
        orig = p.read_bytes()
        p.write_bytes(orig[:-1] + b"?")                                       # 크기 같고 내용만 다름
        with self.assertRaises(SystemExit) as cm:
            E.verify_files(self.local, self.rec)
        self.assertIn("해시", str(cm.exception))
        p.write_bytes(orig)
        (self.local / "pytorch_model.bin").write_text("x", encoding="utf-8")   # 기록에 없는 파일
        with self.assertRaises(SystemExit):
            E.verify_files(self.local, self.rec)
        (self.local / "pytorch_model.bin").unlink()
        (self.local / "vocab.txt").unlink()
        with self.assertRaises(SystemExit):
            E.verify_files(self.local, self.rec)

    def test_load_model_stops_before_loading_on_bad_file(self):
        (self.local / "config.json").write_text("{}", encoding="utf-8")
        called = []
        with self.assertRaises(SystemExit):
            E.load_model(self.record, self.cache, loader=lambda local: called.append(local))
        self.assertEqual(called, [])

    def test_offline_env_before_imports_and_load_settings(self):
        finder = FakeModules()
        env = {k: v for k, v in os.environ.items() if k not in E.OFFLINE_ENV}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.dict(sys.modules):
            for name in FakeModules.NAMES:
                sys.modules.pop(name, None)
            sys.meta_path.insert(0, finder)
            try:
                emb = E.load_model(self.record, self.cache)
            finally:
                sys.meta_path.remove(finder)
        self.assertEqual(set(finder.env_at_import), FakeModules.NAMES)
        for name, seen in finder.env_at_import.items():
            self.assertEqual(seen, {"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1"}, name)
        self.assertEqual(finder.threads, [1])
        st = finder.created[0]
        self.assertEqual(st.args, (str(self.local),))
        self.assertEqual(st.kwargs, {"device": "cpu", "local_files_only": True, "trust_remote_code": False})
        self.assertTrue(st.eval_called)
        self.assertEqual((emb.dim, emb.max_seq_length, emb.threads), (384, 256, 1))

    def test_stops_when_loaded_model_differs_from_record(self):
        for dim, msl, threads in ((383, 256, 1), (384, 512, 1), (384, 256, 4)):
            with self.subTest(dim=dim, msl=msl, threads=threads), self.assertRaises(SystemExit):
                E.load_model(self.record, self.cache, loader=lambda local, d=dim, m=msl, t=threads:
                             (FakeST(str(local), dim=d, msl=m), t))

    def test_missing_record_stops(self):
        with self.assertRaises(SystemExit) as cm:
            E.load_model(self.tmp / "none.json", self.cache)
        self.assertIn("--download", str(cm.exception))


@unittest.skipIf(np is None, "numpy 없음 (잠금 파일 가상환경에서 실행)")
class TestEmbedFunction(unittest.TestCase):
    def emb(self):
        return E.ModelEmbedder(FakeST("x", dim=4, msl=8), 4, 8, {"revision": REV}, 1)

    def test_fixed_settings_and_shape(self):
        e = self.emb()
        texts = [f"text number {i}" for i in range(E.CHUNK + 3)]
        seen = []
        out = e.embed(texts, progress=lambda i, n: seen.append((i, n)))
        self.assertEqual((out.shape, out.dtype), ((len(texts), 4), np.float32))
        self.assertEqual(seen, [(E.CHUNK, len(texts)), (len(texts), len(texts))])
        for args, kwargs in e.model.encode_calls:
            self.assertEqual(kwargs, {"batch_size": 1, "show_progress_bar": False, "convert_to_numpy": True,
                                      "normalize_embeddings": True})
        self.assertEqual(sum(len(a[0]) for a, _ in e.model.encode_calls), len(texts))
        self.assertEqual(e.embed([]).shape, (0, 4))

    def test_token_count_includes_special_tokens(self):
        e = self.emb()
        self.assertEqual(e.token_count("a b c"), 5)
        self.assertEqual(e.model.tokenizer.calls[-1][1], {"add_special_tokens": True, "truncation": False,
                                                          "verbose": False})

    def test_embedding_sha256(self):
        a = np.asarray([[0.5, -1.0], [2.0, 0.25]], dtype=np.float32)
        self.assertEqual(E.embedding_sha256(a), hashlib.sha256(a.astype("<f4").tobytes()).hexdigest())
        self.assertNotEqual(E.embedding_sha256(a), E.embedding_sha256(a[::-1]))


class TestPathsAndFiles(unittest.TestCase):
    def test_cache_outside_repo_and_no_heldout(self):
        with self.assertRaises(SystemExit):
            E.check_cache_dir(E.REPO_ROOT / "hf_cache")
        with self.assertRaises(SystemExit):
            E.check_cache_dir(E.REPO_ROOT)
        with self.assertRaises(SystemExit):
            E.check_cache_dir(E.REPO_ROOT.parent / "benign_heldout_sealed" / "cache")
        self.assertEqual(E.CACHE_DEFAULT, E.REPO_ROOT.parent / "hf_cache")
        E.check_cache_dir(E.CACHE_DEFAULT)

    def test_heldout_record_path_refused(self):
        with self.assertRaises(SystemExit) as cm:
            E.main(["--check", "--record", str(E.REPO_ROOT.parent / "mcptox_heldout_sealed" / "x.json")])
        self.assertIn("heldout", str(cm.exception))

    def test_wanted_files_and_license(self):
        for n in ("modules.json", "model.safetensors", "1_Pooling/config.json", "2_Dense/config.json", "LICENSE",
                  "license.txt", "README.md"):
            self.assertTrue(E.wanted_file(n), n)
        for n in ("pytorch_model.bin", "onnx/model.onnx", "openvino/x.xml", "1_Pooling/sub/x.json", "docs/LICENSE",
                  "tf_model.h5", "rust_model.ot"):
            self.assertFalse(E.wanted_file(n), n)
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "README.md").write_text("---\r\nlicense: mit\r\n---\r\n", encoding="utf-8")
            self.assertEqual(E.card_license(Path(d)), "mit")
            (Path(d) / "README.md").write_text("# no front matter\nlicense: x\n", encoding="utf-8")
            self.assertIsNone(E.card_license(Path(d)))

    def test_import_has_no_heavy_dependencies(self):
        src = (E.HERE / "embed.py").read_text(encoding="utf-8")
        top = [ln for ln in src.splitlines() if ln.startswith(("import ", "from "))]
        for ln in top:
            for heavy in ("torch", "sentence_transformers", "huggingface_hub", "numpy", "transformers"):
                self.assertNotIn(heavy, ln)


# ---------------------------------------------------------------- 가짜 모델·모듈

class FakeTokenizer:
    def __init__(self):
        self.calls = []

    def __call__(self, text, **kw):
        self.calls.append((text, kw))
        return {"input_ids": [101] + list(range(len(text.split()))) + [102]}


class FakeST:
    def __init__(self, *args, dim=384, msl=256, **kwargs):
        self.args, self.kwargs, self.dim, self.max_seq_length = args, kwargs, dim, msl
        self.eval_called, self.encode_calls, self.tokenizer = False, [], FakeTokenizer()

    def eval(self):
        self.eval_called = True

    def get_embedding_dimension(self):
        return self.dim

    def encode(self, texts, **kwargs):
        self.encode_calls.append(((list(texts),), kwargs))
        out = []
        for t in texts:
            h = hashlib.sha256(t.encode("utf-8")).digest()
            v = [h[i] / 255 + 0.1 for i in range(self.dim)]
            n = sum(x * x for x in v) ** 0.5
            out.append([x / n for x in v])
        return np.asarray(out, dtype=np.float32) if np is not None else out


class FakeModules(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """torch·huggingface_hub·sentence_transformers 대신: 불러올 때의 오프라인 환경 변수를 기록한다."""
    NAMES = {"torch", "huggingface_hub", "huggingface_hub.constants", "sentence_transformers"}

    def __init__(self):
        self.env_at_import, self.threads, self.created = {}, [], []

    def find_spec(self, name, path=None, target=None):
        if name in self.NAMES:
            return importlib.util.spec_from_loader(name, self, is_package=name == "huggingface_hub")
        return None

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        name = module.__name__
        self.env_at_import[name] = {k: os.environ.get(k) for k in ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE")}
        finder = self
        if name == "torch":
            module.set_num_threads = lambda n: finder.threads.append(n)
            module.get_num_threads = lambda: finder.threads[-1] if finder.threads else 8
        elif name == "huggingface_hub.constants":
            module.HF_HUB_OFFLINE = os.environ.get("HF_HUB_OFFLINE") == "1"
        elif name == "sentence_transformers":
            import huggingface_hub.constants  # noqa: F401  (진짜 패키지처럼 같이 불러옴)

            def make(*args, **kwargs):
                st = FakeST(*args, **kwargs)
                finder.created.append(st)
                return st
            module.SentenceTransformer = make


if __name__ == "__main__":
    unittest.main()
