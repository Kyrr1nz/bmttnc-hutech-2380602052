import copy
import json
from pathlib import Path
import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from PIL import Image
from crypto.classical import Caesar, Vigenere, RailFence, Playfair, Transposition, frequency, break_caesar
from crypto.rsa import RSAKey, is_probable_prime
from crypto.keys import KeyBundle, canonical, wrap_key, unwrap_key
from crypto.vault import encrypt_file, decrypt_file, open_record, sign_file, verify_file, CHUNK_SIZE
from crypto.stego import hide, extract, capacity
from crypto import dh


@pytest.mark.parametrize("cipher,plain,ciphertext", [
    (Caesar(3), "Attack at dawn!", "Dwwdfn dw gdzq!"),
    (Vigenere("LEMON"), "ATTACKATDAWN", "LXFOPVEFRNHR"),
    (RailFence(3), "WEAREDISCOVEREDFLEEATONCE", "WECRLTEERDSOEEFEAOCAIVDEN"),
    (Playfair("PLAYFAIR EXAMPLE"), "HIDETHEGOLDINTHETREXESTUMP", "BMODZBXDNABEKUDMUIXMMOUVIF"),
])
def test_known_vectors(cipher, plain, ciphertext):
    assert cipher.encrypt(plain) == ciphertext
    assert cipher.decrypt(ciphertext) == plain


@pytest.mark.parametrize("text", ["", "a", "Điện toán 🔑", "with trailing space  ", "a" * 101])
def test_reversible_ciphers(text):
    for cipher in (Caesar(-17), Vigenere("SECRET"), RailFence(7), Transposition("BALLOON")):
        assert cipher.decrypt(cipher.encrypt(text)) == text


def test_classical_limits_and_frequency():
    assert Playfair("KEY").encrypt("XX")
    with pytest.raises(ValueError): Vigenere("")
    with pytest.raises(ValueError): RailFence(1)
    with pytest.raises(ValueError): Playfair("KEY").decrypt("ABC")
    assert frequency("AaB!")[0]["count"] == 2
    assert frequency("")[0]["percent"] == 0
    assert break_caesar("DWWDFN")[3]["plaintext"] == "ATTACK"
    assert Transposition("ZEBRAS").encrypt("WEAREDISCOVEREDFLEEATONCE") == "EVLNACDTESEAROFODEECWIREE"


@pytest.fixture(scope="module")
def rsa_key(): return RSAKey.generate(2048)


def test_rsa_interoperability_and_tamper(rsa_key):
    key = rsa_key
    native = rsa.RSAPrivateNumbers(key.p, key.q, key.d, key.d % (key.p - 1), key.d % (key.q - 1),
                                  pow(key.q, -1, key.p), rsa.RSAPublicNumbers(key.e, key.n)).private_key()
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=b"context")
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
    message = b"independent RFC 8017 interoperability"
    assert native.decrypt(key.public().encrypt(message, b"context"), oaep) == message
    assert key.decrypt(native.public_key().encrypt(message, oaep), b"context") == message
    native.public_key().verify(key.sign(message), message, pss, hashes.SHA256())
    assert key.public().verify(message, native.sign(message, pss, hashes.SHA256()))
    assert not key.public().verify(message + b"!", key.sign(message))
    assert not key.public().verify(message, b"\0" * key.size)
    with pytest.raises(ValueError): key.decrypt(key.encrypt(message), b"wrong-label")
    with pytest.raises(ValueError): key.encrypt(b"x" * 300)
    with pytest.raises(ValueError): key.decrypt(b"\xff" * key.size)


def test_miller_rabin():
    for prime in (2, 3, 47, 101, 65537): assert is_probable_prime(prime)
    for composite in (-1, 0, 1, 4, 561, 1105, 3215031751): assert not is_probable_prime(composite)


def test_rsa_negative_public_modulus_rejected(rsa_key):
    public = rsa_key.public().to_dict()
    public["n"] = hex(-rsa_key.n)
    with pytest.raises(ValueError): RSAKey.from_dict(public)


def test_dh_group_and_invalid_peers():
    a, A = dh.generate(); b, B = dh.generate()
    assert dh.P.bit_length() == 3072
    assert dh.shared(a, B) == dh.shared(b, A)
    for peer in (0, 1, dh.P - 1, dh.P, dh.P - 2):
        with pytest.raises(ValueError): dh.shared(a, peer)


def test_keys_and_wrap(tmp_path, rsa_key):
    for bundle in (KeyBundle.generate(), KeyBundle("RSA", rsa_key, rsa_key)):
        path = tmp_path / (bundle.kind + ".vaultkey")
        bundle.save(path, "long passphrase")
        assert KeyBundle.load(path, "long passphrase").public() == bundle.public()
        with pytest.raises(ValueError): KeyBundle.load(path, "wrong passphrase")
        wrapped = wrap_key(bundle.public(), b"k" * 32, b"binding")
        assert unwrap_key(bundle, wrapped, b"binding") == b"k" * 32
        with pytest.raises((ValueError, InvalidTag)): unwrap_key(bundle, wrapped, b"different-binding")


@pytest.mark.parametrize("size", [0, 1, CHUNK_SIZE, CHUNK_SIZE + 23])
def test_streaming_vault_and_atomic_tamper_rejection(tmp_path, size):
    source = tmp_path / "source.bin"
    source.write_bytes(bytes(range(256)) * (size // 256) + b"x" * (size % 256))
    bundle = KeyBundle.generate()
    encrypted = tmp_path / "encrypted"
    record = encrypt_file(source, "alice", bundle, encrypted)
    def read(i): return (encrypted / f"{i}.bin").read_bytes()
    destination = tmp_path / "downloaded.bin"
    meta = decrypt_file(record, bundle, "alice", bundle.public(), read, destination)
    assert destination.read_bytes() == source.read_bytes()
    assert meta["size"] == size
    destination.write_bytes(b"keep original")
    with pytest.raises(ValueError):
        decrypt_file(record, bundle, "alice", bundle.public(), lambda i: read(i)[:-1] + bytes([read(i)[-1] ^ 1]), destination)
    assert destination.read_bytes() == b"keep original"
    assert not list(tmp_path.glob("*.part"))
    altered = copy.deepcopy(record); altered["manifest"]["owner"] = "mallory"
    with pytest.raises(ValueError): open_record(altered, bundle, "alice", bundle.public())
    signed = sign_file(source, bundle)
    assert verify_file(source, signed, bundle.public())
    source.write_bytes(b"changed")
    assert not verify_file(source, signed, bundle.public())


def test_lsb_capacity_alpha_and_bounds(tmp_path):
    source, target = tmp_path / "source.png", tmp_path / "stego.png"
    Image.new("RGBA", (64, 64), (110, 87, 23, 117)).save(source)
    payload = bytes(range(256))
    hide(source, target, payload)
    assert extract(target) == payload
    assert Image.open(target).getpixel((0, 0))[3] == 117
    with pytest.raises(ValueError): hide(source, target, b"x" * (capacity(64, 64) + 1))
    with pytest.raises(ValueError): extract(source)
    hide(source, target, b"")
    assert extract(target) == b""
