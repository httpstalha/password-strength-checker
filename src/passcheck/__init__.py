"""Offline, pattern-aware password strength checker.

Analysis runs entirely on the local machine: no password is stored, logged
or sent over the network.
"""
from .analyzer import analyze_password
from .suggestions import generate_passphrase, generate_password

__all__ = ["analyze_password", "generate_passphrase", "generate_password"]
__version__ = "0.1.0"
