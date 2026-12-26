import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from ..metro.graph import station_code


@dataclass(frozen=True)
class EndpointKeys:
    exchange: X25519PrivateKey = field(repr=False)
    signing: Ed25519PrivateKey = field(repr=False)

    @classmethod
    def generate(cls) -> "EndpointKeys":
        return cls(X25519PrivateKey.generate(), Ed25519PrivateKey.generate())


@dataclass(frozen=True)
class PublicEndpoint:
    exchange: X25519PublicKey
    signing: Ed25519PublicKey


@dataclass(frozen=True)
class PublicDirectory:
    ali: PublicEndpoint
    mohsen: PublicEndpoint
    stations: Mapping[int, Ed25519PublicKey]
    control: Ed25519PublicKey


@dataclass(frozen=True)
class Keys:
    ali: EndpointKeys = field(repr=False)
    mohsen: EndpointKeys = field(repr=False)
    stations: Mapping[int, Ed25519PrivateKey] = field(repr=False)
    control: Ed25519PrivateKey = field(repr=False)
    public: PublicDirectory


def generate_keys(stations: Iterable[int], public_path: str | Path | None = None) -> Keys:
    codes = [station_code(c) for c in stations]
    if len(set(codes)) != len(codes):
        raise ValueError("duplicate station code")
    ali, mohsen = EndpointKeys.generate(), EndpointKeys.generate()
    private = {c: Ed25519PrivateKey.generate() for c in codes}
    control = Ed25519PrivateKey.generate()
    public = PublicDirectory(
        PublicEndpoint(ali.exchange.public_key(), ali.signing.public_key()),
        PublicEndpoint(mohsen.exchange.public_key(), mohsen.signing.public_key()),
        {c: k.public_key() for c, k in private.items()},
        control.public_key())
    if public_path is not None:
        save_public_keys(public, public_path)
    return Keys(ali, mohsen, private, control, public)


def save_public_keys(directory: PublicDirectory, path: str | Path) -> None:
    def raw(key):
        return key.public_bytes_raw().hex()

    def endpoint(e):
        return {"exchange": raw(e.exchange), "signing": raw(e.signing)}

    data = {"ali": endpoint(directory.ali), "mohsen": endpoint(directory.mohsen),
            "stations": {str(c): raw(k) for c, k in directory.stations.items()},
            "control": raw(directory.control)}
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, indent=2), encoding="utf-8")


def load_public_keys(path: str | Path) -> PublicDirectory:
    def key(cls, text):
        value = bytes.fromhex(text)
        if len(value) != 32:
            raise ValueError("public keys must be 32 bytes")
        return cls.from_public_bytes(value)

    def endpoint(e):
        return PublicEndpoint(key(X25519PublicKey, e["exchange"]), key(Ed25519PublicKey, e["signing"]))

    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        stations = {}
        for code, text in data["stations"].items():
            if str(station_code(int(code))) != code:
                raise ValueError("invalid station code")
            stations[int(code)] = key(Ed25519PublicKey, text)
        return PublicDirectory(endpoint(data["ali"]), endpoint(data["mohsen"]), stations,
                               key(Ed25519PublicKey, data["control"]))
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("invalid public key directory") from error
