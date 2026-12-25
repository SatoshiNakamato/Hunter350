"""Tests for the opt-in encrypted GitHub state adapter."""
import base64, json
import pytest
from cryptography.fernet import Fernet
from hunter350.state_repository import GitHubEncryptedStateStore, StateRepositoryError

class FakeGitHub:
    def __init__(self):
        self.files, self.counter = {}, 0
    def __call__(self, method, url, headers, body):
        path = url.split("/contents/",1)[1].split("?",1)[0]
        if method == "GET":
            if path not in self.files:
                return 404, b"{}"
            content, sha = self.files[path]
            return 200, json.dumps({"content":base64.b64encode(content).decode(),"sha":sha}).encode()
        payload = json.loads(body)
        old = self.files.get(path)
        if path == "state/manifest.json" and ((old and payload.get("sha") != old[1]) or (not old and payload.get("sha"))):
            return 409, b"{}"
        raw = base64.b64decode(payload["content"])
        self.counter += 1
        sha = "blob-" + str(self.counter)
        self.files[path] = (raw,sha)
        return 201, json.dumps({"sha":sha}).encode()

@pytest.fixture
def store():
    fake = FakeGitHub()
    instance = GitHubEncryptedStateStore(repository="owner/private-state",token="test-token",
        encryption_key=Fernet.generate_key().decode(),transport=fake)
    return instance,fake

def test_round_trip_stores_only_ciphertext(store):
    instance,fake = store
    snapshot = b'{"synthetic":"fixture-only"}'
    info = instance.save(snapshot)
    path = "state/objects/" + info.object_id + ".fernet"
    assert snapshot not in fake.files[path][0]
    restored, loaded = instance.load()
    assert restored == snapshot and loaded.generation == 1

def test_manifest_advances_generations(store):
    instance,_ = store
    assert instance.save(b"first").generation == 1
    assert instance.save(b"second").generation == 2
    assert instance.load()[0] == b"second"

def test_missing_manifest_returns_none(store):
    assert store[0].load() is None

def test_tampered_ciphertext_is_rejected(store):
    instance,fake = store
    info = instance.save(b"fixture")
    path = "state/objects/" + info.object_id + ".fernet"
    fake.files[path] = (b"tampered",fake.files[path][1])
    with pytest.raises(StateRepositoryError,match="integrity"):
        instance.load()

def test_invalid_repository_is_rejected():
    with pytest.raises(StateRepositoryError,match="owner/repository"):
        GitHubEncryptedStateStore(repository="../public",token="x",encryption_key=Fernet.generate_key().decode())

def test_missing_token_is_rejected():
    with pytest.raises(StateRepositoryError,match="TOKEN"):
        GitHubEncryptedStateStore(repository="owner/state",token="",encryption_key=Fernet.generate_key().decode())

def test_empty_and_oversized_snapshots_are_rejected(store):
    instance,_ = store
    with pytest.raises(ValueError):
        instance.save(b"")
    with pytest.raises(ValueError):
        instance.save(b"x" * (32*1024*1024+1))
