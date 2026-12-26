"""Optional audit of commitments in the small-integer Schnorr teaching model."""

from dataclasses import dataclass
from enum import Enum

from .schnorr_toy import G, P, Q, verify_equation

@dataclass(frozen=True)
class ToyTranscript:
    """Public commitment r, explicit teaching challenge e, and response s."""

    r: int
    e: int
    s: int


class NonceAudit(str, Enum):
    DISTINCT_COMMITMENTS = "distinct_commitments"
    INDISTINGUISHABLE = "indistinguishable"
    REUSE_EVIDENCE = "reuse_evidence"


def verify_transcript(y: int, transcript: ToyTranscript) -> bool:
    """Check a public transcript in the fixed toy group (P, Q, G).

    Require strict integers, nonidentity subgroup elements for y and r,
    and 0 <= e, s < Q. Raise ValueError for malformed inputs. Return
    the result of the existing Schnorr verification equation for valid
    inputs. An explicit challenge models the guide's numeric example.
    """
    values = (y, transcript.r, transcript.e, transcript.s)
    if any(type(v) is not int for v in values):
        raise ValueError("values must be integers")
    if any(not 1 < v < P or pow(v, Q, P) != 1 for v in (y, transcript.r)):
        raise ValueError("y and r must be nonidentity subgroup elements")
    if not (0 <= transcript.e < Q and 0 <= transcript.s < Q):
        raise ValueError("e and s must be in 0..q-1")
    return verify_equation(P, Q, G, y, transcript.r, transcript.e, transcript.s)


def compare_challenges(first: int, second: int) -> tuple[int, bool]:
    """Return the canonical residue of first - second and its invertibility.

    Both operands are strict integers in 0..Q-1. Raise ValueError for an
    invalid operand. In the fixed prime-order group only residue 0 is
    noninvertible. The result uses public challenges only.
    """
    if any(type(v) is not int or not 0 <= v < Q for v in (first, second)):
        raise ValueError("invalid challenge")
    d = (first - second) % Q
    return d, d != 0  # q اول است، پس هر باقیماندهٔ ناصفر وارون دارد


def audit_nonce_pair(y: int, first: ToyTranscript, second: ToyTranscript) -> NonceAudit:
    """Classify two valid transcripts under the same toy public key.

    Raise ValueError if either transcript is malformed or fails verification.
    Different commitments are distinct. An equal commitment with equal
    challenges is indistinguishable from a duplicate observation.
    An equal commitment with distinct challenges is evidence of nonce reuse.
    """
    if not (verify_transcript(y, first) and verify_transcript(y, second)):
        raise ValueError("transcript does not verify")
    if first.r != second.r:
        return NonceAudit.DISTINCT_COMMITMENTS
    if first.e == second.e:
        return NonceAudit.INDISTINGUISHABLE
    return NonceAudit.REUSE_EVIDENCE
