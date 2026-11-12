"""Small source-oriented IR; byte offsets refer to the original input."""
from dataclasses import dataclass


@dataclass
class Expression:
    text: str
    changed: bool = False


@dataclass
class Edit:
    start: int
    end: int
    text: str


@dataclass
class Conditional:
    start: int
    end: int
    reason: str
