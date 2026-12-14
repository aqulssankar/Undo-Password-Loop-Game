"""
Undo Password: the secret is the full typing-and-undo sequence, not just the final text.

Example:
    type "sunrise" -> undo x3 (leaves "sunr") -> type "ay"  => final text "sunray"

Someone who only learns "sunray" (e.g. from a leaked plaintext list) still can't
log in, because the undo steps are part of the secret.

Each undo removes exactly one character (one keystroke).
"""

import hashlib
import hmac
import json
import os
from dataclasses import dataclass, field

TYPE, UNDO = "T", "U"
Sequence = list[tuple[str, object]]  # [("T", "sunrise"), ("U", 3), ("T", "ay")]


# ----------------------------------------------------------------------------
# Recording what the user does
# ----------------------------------------------------------------------------
@dataclass
class PasswordRecorder:
    """Tracks keystrokes and undos, and builds a canonical sequence."""

    buffer: list[str] = field(default_factory=list)
    sequence: Sequence = field(default_factory=list)

    def type(self, text: str) -> None:
        if not text:
            return
        self.buffer.extend(text)
        if self.sequence and self.sequence[-1][0] == TYPE:  # merge adjacent typing
            self.sequence[-1] = (TYPE, self.sequence[-1][1] + text)
        else:
            self.sequence.append((TYPE, text))

    def undo(self, times: int = 1) -> None:
        if times < 1:
            return
        if times > len(self.buffer):
            raise ValueError(f"Cannot undo {times} times; only {len(self.buffer)} characters typed.")
        del self.buffer[-times:]
        if self.sequence and self.sequence[-1][0] == UNDO:  # merge adjacent undos
            self.sequence[-1] = (UNDO, self.sequence[-1][1] + times)
        else:
            self.sequence.append((UNDO, times))

    @property
    def final_text(self) -> str:
        return "".join(self.buffer)


def replay(sequence: Sequence) -> str:
    """Replay a sequence, validating it, and return the final text."""
    rec = PasswordRecorder()
    for op, arg in sequence:
        if op == TYPE and isinstance(arg, str):
            rec.type(arg)
        elif op == UNDO and isinstance(arg, int) and not isinstance(arg, bool):
            rec.undo(arg)
        else:
            raise ValueError(f"Bad step: {(op, arg)!r}")
    return rec.final_text


def canonical(sequence: Sequence) -> bytes:
    """Unambiguous, normalized encoding of the sequence (merges adjacent steps)."""
    rec = PasswordRecorder()
    replay_into(rec, sequence)
    return json.dumps(rec.sequence, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def replay_into(rec: PasswordRecorder, sequence: Sequence) -> None:
    for op, arg in sequence:
        if op == TYPE:
            rec.type(arg)
        elif op == UNDO:
            rec.undo(arg)
        else:
            raise ValueError(f"Bad step: {(op, arg)!r}")


# ----------------------------------------------------------------------------
# Storing and verifying (salted, slow hash of the WHOLE sequence)
# ----------------------------------------------------------------------------
def _kdf(data: bytes, salt: bytes) -> bytes:
    return hashlib.scrypt(data, salt=salt, n=2**14, r=8, p=1, dklen=32)


def create_record(sequence: Sequence, require_undo: bool = True) -> dict:
    """Return what the server should store. The sequence itself is never stored."""
    if require_undo and not any(op == UNDO for op, _ in sequence):
        raise ValueError("An undo password must include at least one undo.")
    salt = os.urandom(16)
    return {"salt": salt.hex(), "hash": _kdf(canonical(sequence), salt).hex()}


def verify(record: dict, attempt: Sequence) -> bool:
    try:
        data = canonical(attempt)
    except ValueError:
        return False
    expected = bytes.fromhex(record["hash"])
    actual = _kdf(data, bytes.fromhex(record["salt"]))
    return hmac.compare_digest(expected, actual)


# ----------------------------------------------------------------------------
# The "password timeline" (show this only to the user while they create it)
# ----------------------------------------------------------------------------
def render_timeline(sequence: Sequence) -> str:
    rec = PasswordRecorder()
    lines = []
    for i, (op, arg) in enumerate(sequence, 1):
        if op == TYPE:
            rec.type(arg)
            label = f'type  "{arg}"'
        else:
            rec.undo(arg)
            label = f"undo  x{arg}  \u21ba"  # small loop marks an undo point
        lines.append(f"{i}. {label:<18} -> {rec.final_text}")
    return "\n".join(lines)


# ----------------------------------------------------------------------------
# Demo
# ----------------------------------------------------------------------------
if __name__ == "__main__":
    # Create the password: type "sunrise", undo 3, type "ay"
    r = PasswordRecorder()
    r.type("sunrise")
    r.undo(3)
    r.type("ay")

    print("Timeline:")
    print(render_timeline(r.sequence))
    print("\nFinal text:", r.final_text)

    stored = create_record(r.sequence)
    print("Stored record:", stored)

    # Login attempts
    correct = [(TYPE, "sunrise"), (UNDO, 3), (TYPE, "ay")]
    just_final_text = [(TYPE, "sunray")]
    wrong_undo_count = [(TYPE, "sunrise"), (UNDO, 2), (TYPE, "ay")]  # different final text anyway
    same_text_other_path = [(TYPE, "sunra"), (UNDO, 1), (TYPE, "ray")]  # also "sunray"

    print("\nCorrect sequence:         ", verify(stored, correct))               # True
    print("Final text only:          ", verify(stored, just_final_text))         # False
    print("Wrong undo count:         ", verify(stored, wrong_undo_count))        # False
    print("Same text, different path:", verify(stored, same_text_other_path))    # False
